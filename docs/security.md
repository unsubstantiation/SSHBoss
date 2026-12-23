# Security: authentication, IPC boundaries, threat models and lifecycle policies

**Part 1** summarizes how authentication and IPC work. **Part 2** records
assets, actors, threats, controls, residual risks, and lifecycle policy
per secret class.

**Status: analysis only.** Not an independent security review or
production acceptance record; claims are bounded to named source,
fixture, or host evidence, never a live deployment.

## Part 1 — Authentication and IPC boundaries

### Vault gate

A local vault password is required before saved sessions or credentials
are exposed. Desktop uses an encrypted container (`sshboss.dat`);
Android and legacy storage use `sessions.key` and `sessions.ini`. The
password is never stored. Unlock derives a wrapping key with Argon2id
(64 MiB, 3 iterations, 1 lane) for a random 256-bit master key, sealed
with AES-256-GCM. Android additionally wraps that envelope with an
`AndroidKeyStore`-backed AES-256-GCM key, so a stolen `sessions.key`
alone does not open the vault; the whole `sessions.ini` may live inside
an authenticated container instead. A locked or corrupt vault fails
closed, never as an empty store. Details and lifecycle: §2,
[vault and backup](vault-and-backup.md).

### Service, IPC, and web content

The Rust service runs in-process with the GUI over a loopback HTTP
surface. There is no separate GUI–service token; the vault gate is the
boundary. The service binds only loopback and refuses non-loopback
automation requests. `--shell-upload` only stages files for
confirmation. The automation channel is loopback-only under the same
gate; desktop instance activation uses authenticated loopback IPC, while
Android uses the in-process bridge with no desktop activation listener.
A same-user process able to read the local IPC token is inside the
automation trust boundary. See [automation channel](automation-channel.md).

Tauri IPC is an in-process bridge, not a network API. Packaged
navigation permits only the app's own document and rejects remote or
unsafe schemes. Capabilities and CSP constrain the page, but CSP is not
an XSS boundary: the UI permits inline code, so server-provided text
must remain inert and be rendered safely. The page uses the service's
JSON API, not local files or process memory. Session JSON is redacted
before reaching the page — passwords, passphrases, proxy/tunnel
passwords, key material, and S3 session tokens are stripped
(`crates/sshboss-service/src/tabs.rs`) — so the page cannot read the
vault password, in-memory master key, or stored secrets directly.

### Credentials, host keys, transport

Credentials live only inside the vault (encrypted with the master key)
or are supplied per connection, never in argv, environment, or
diagnostics. S3 session tokens require the remember switch on a saved
site and are stripped from session JSON. Kerberos credentials are never
stored; GSSAPI uses the system cache (`libgssapi_krb5.so.2` on Linux,
SSPI on Windows). See §3–§4.

Host keys are verified against the saved record; a changed key is
refused, never silently accepted. First connection records the key
(TOFU); a saved site may pin a specific key. There is no
verification-skipping fallback. See [SSH jump hosts](ssh-tunnels.md).

TLS verification is enabled for WebDAV, S3, and FTP/FTPS. Proxies and
jump hosts are per-session, with saved credentials in the vault. A
configured jump is mandatory when set; forwarding failures are reported
and never retried directly. FTP/WebDAV/S3 jump routing uses a loopback
SOCKS5 relay with a fresh per-relay credential — not isolation against
privileged or same-user memory inspection; local denial of service
remains possible. SSH SOCKS proxies with a username must negotiate
username/password authentication; SSH local-proxy/exclusion rules can
intentionally allow direct connections, so review them. The in-app RDP
viewer uses a destination-bound SSH channel, verifies destination TLS
certificate and hostname, and never falls back to direct TCP when a jump
is required. Linux GSSAPI/Windows SSPI require mutual authentication
before the SSH MIC; delegation is off by default and exposes
credentials to the remote peer when enabled. Destination GSSAPI
settings do not configure the jump host; Android system GSSAPI and
GSSAPI key exchange are unsupported.

Shell-upload staging, session import, and backup restore all require
explicit confirmation before connecting, writing, or overwriting.
Import never silently overwrites; conflicts are reported for the user
to resolve.

### Open verification items

- Rust tests cover proxy/jump behavior, SSH authentication, navigation
  policy, and IPC guards; Linux/Windows CI runs packaged desktop checks.
  Android CI compiles the target and verifies the signed APK's package
  and signature, but does not install it on an emulator or device. See
  [capabilities and verification](capabilities.md).
- Independent review of credential handling and log redaction.
- Production-KDC, Active Directory, cross-realm, and encryption-type
  acceptance for GSSAPI.
- Real Android share-sheet providers and physical devices.
- No proof of resistance to a compromised same-user process, malicious
  WebView content, every third-party server, or every production
  Kerberos environment.

## Part 2 — Threat models and lifecycle policies

### Method and actors

| Class | Meaning |
| --- | --- |
| Source control | Visible in the named Rust module; the only path that can produce it. |
| Host test | Rust/JavaScript test without a network peer (loopback fixtures only where stated). |
| Fixture | Isolated CI fixture (Linux MIT KDC/OpenSSH or loopback WebDAV/FTP/S3 server); several not in the default local run. Older Android-emulator evidence is not in current CI. |
| Not established | No repository evidence; an open item, not a mitigation. |

Actors: **A1** same-OS-user process (the practical desktop boundary);
**A2** another local user/unprivileged process; **A3** remote
destination or its attacker; **A4** jump host or watcher; **A5**
network attacker; **A6** holder of a configuration-directory copy or
backup; **A7** KDC or impersonator.

### 1. Viewer and tunnel combinations

| Component | Implementation | Boundary |
| --- | --- | --- |
| SSH destination transport | `crates/sshboss-proto/src/ssh.rs`, `sftp.rs`, `scp.rs` | One connection per tab; destination and jump keys verified separately. |
| SSH jump (`direct-tcpip`) | `crates/sshboss-proto/src/tunnel.rs` (`SshJumpTunnel`) | Jump resolves/relays; destination credentials only on the destination transport. |
| Loopback SOCKS5h relay (FTP/FTPS/WebDAV/S3) | `SshJumpTunnel::start_socks5_relay`, `handle_socks5_jump_client` | `127.0.0.1` only, fresh 32-byte random password per relay, ≤128 concurrent handshakes, each `CONNECT` its own `direct-tcpip` channel. |
| Explicit local listen (`-L`) | `start_local_listen_tunnel` | Loopback only; only the client-reserved source endpoint accepted. |
| In-app RDP viewer | `rdp_transport.rs`, `rdp_connector.rs`, `rdp_bridge.rs`, `rdp_routes.rs` | Destination-bound direct/SSH stream, verified TLS, bounded queues, tab/generation-bound; no external forward or ticket. |
| Built-in X2Go/KDrive viewer | `crates/sshboss-proto/src/x2go_control.rs`, `kdrive_wire.rs` | In-process; wire types redact cookies/payloads in `Debug`. |

| # | Threat | Actors | Control | Residual risk |
| --- | --- | --- | --- | --- |
| T1.1 | Local process drives an RDP viewer via a forwarded port | A1, A2 | No loopback viewer forward; IPC scoped to owning tab/generation. | Same-user process with memory access can compromise a session. |
| T1.2 | RDP route becomes a general local proxy | A1, A2 | Destination-bound stream only; no forwarding listener. | Compromised process acts with its own privileges. |
| T1.3 | SOCKS5h relay password guessing | A1, A2 | Fixed user, 32-byte `OsRng` password, constant-time compare (`subtle::ConstantTimeEq`), 10 s timeout, 128-connection cap, listener closed on shutdown. | Loopback reachability is the real boundary; stops unrelated tooling, not memory inspection. |
| T1.4 | Local process uses an explicit `-L` port | A1, A2 | Reserved source endpoint only; other peers refused. | Same-user process can bind/imitate the endpoint first — denial of the user's forward, not access to another destination. |
| T1.5 | Forwarding failure degrades to direct | A5 | Configured RDP jump mandatory; failed SSH forwarding reported, never retried direct; configured direct proxy refused, not bypassed. | CI covers selected direct/SSH-routed xrdp and mock failures only. |
| T1.6 | Viewer passwords reach argv/logs | A1, A2, A6 | Per-connection IPC, not launcher args/ticket files; responses omit passwords. | May remain in WebView/library/process memory; not independently reviewed. |
| T1.8 | Abandoned RDP viewer persists indefinitely | A1, A2 | Bounded lease; closing viewer/tab cancels work and closes the bridge. | Peer may retain a disconnected desktop session or displayed data. |
| T1.9 | Jump host sees destination credentials | A4 | Separate destination authentication; destination GSSAPI does not enable GSSAPI/delegation to the jump. | Jump sees metadata and, for unencrypted inner protocols behind a broken outer channel, plaintext. Keep end-to-end TLS inside tunnels where possible. |
| T1.10 | Android viewer intents widen exposure | A1 | In-app viewers only; no external RDP intents. | Physical Android behavior unverified. |

**Lifecycle.** File protocols may use an authenticated loopback SOCKS
relay; the RDP viewer owns a destination-bound stream (and SSH channel
when configured) with no external forward. Closing the viewer/tab
cancels setup and stops the actor (abandoned viewers expire on the
lease); closing a tab ends its relay and jump tunnel. The server may
retain a disconnected desktop session. Per-viewer RDP credentials are
not saved; no external ticket/launcher command is produced. Saved
credentials follow §2. On process or local-account compromise, close
sessions and rotate affected server credentials.

### 2. Stored credentials and the vault

| Asset | Location | Protection |
| --- | --- | --- |
| Master key (32 bytes) | Memory only while unlocked (`Zeroizing`), sealed in `sessions.key` | Argon2id (m=64 MiB, t=3, p=1, 16-byte salt, v=0x13), AES-256-GCM, `SSHBVLT1` magic. `crates/sshboss-platform/src/password_vault.rs`. |
| Android envelope | `sessions.key` (`SSHBKST1`) | Argon2id envelope double-wrapped by an `AndroidKeyStore` AES-256-GCM key; hardware backing device-dependent; not exercised on emulator/device in CI. |
| Vault password | Never stored | ≥8 Unicode chars, ≤1024 UTF-16 units on setup/change; existing shorter passwords still unlock. |
| Session passwords, passphrases, proxy/tunnel passwords | Session store, per-field encrypted with master key (`sshboss_crypto::encrypt_password`) | Android may hold the whole INI in an authenticated container (`SecretVault::read_session_ini`/`write_session_ini`). |
| Vault SSH/TLS material (`vaultkey://`, `vaulttls://`) | Encrypted blobs in config directory | Decrypted only into private temp files for one connection (`crates/sshboss-engine/src/vault_material.rs`). |
| Backups | User-chosen file | `/api/backup/export` needs unlocked vault + independent backup password (≥8 Unicode chars, ≤1024 UTF-16 units for new exports; existing shorter ones usable for import; Argon2id 64 MiB/three passes, AES-256-GCM with header as AAD); plaintext key export refused. |

| # | Threat | Actors | Control | Residual risk |
| --- | --- | --- | --- | --- |
| T2.1 | Offline guessing vs stolen `sessions.key`/backup | A6 | Argon2id 64 MiB/three passes on envelope and backups; password never leaves the KDF call. | Weak passwords remain guessable; no strength policy beyond length. |
| T2.2 | Config-directory/backup theft | A6 | Field encryption; whole-store container on Android; no plaintext key export; import needs unlocked vault + confirmation. | Stolen backup + weak password = T2.1. |
| T2.3 | Same-user process reads memory/staged files | A1 | Owner-only staged material, removed on drop; refused removals recorded via `note_unwiped_secret_material` and retried on next unlock's recovery scan. | Memory inspection and crash-before-removal are not preventable; leftovers are at least nameable. |
| T2.4 | Leftover private-key file after crash | A1, A6 | Private directories, exclusive temp files, `Drop` removal, next-unlock recovery scan, report slot. | Power loss between publish and removal leaves a file until next unlock. |
| T2.5 | Secret in logs/XML action log | A1, A6 | Session JSON redacted before the page (`tabs.rs`); S3 tokens refused at save/export; action log records operations only. | Redaction not independently reviewed; treat logs as sensitive. |
| T2.6 | Password change leaves old ciphertext readable | A6 | `/api/vault/change-password` re-wraps the master key; field ciphertext unchanged under the same key. | Copied config + old password keeps access. No master-key rotation / re-encryption sweep. |
| T2.7 | Locked vault read as empty | A1 | Locked/corrupt store never read as empty; `/api/vault/retry-lock` for incomplete locks. | Abort without lock leaves nothing: the key is memory-only. |
| T2.8 | Unreferenced keys leak via backup/UI | A6 | Session JSON never carries key material; backups include vault keys only after password check; `/api/vault/keys` exposes labels/references only. | Backup contains selected keys and keys required by selected sessions; recipient can access them. |

**Lifecycle.** *Creation:* first use generates a random master key
sealed with the user's password; Android adds the Keystore envelope and
upgrades legacy envelopes on unlock. *Storage:* owner-only directories,
atomic replace; no secret in argv/environment/IPC beyond the typed
password. *Use:* master key copied only for a seal/open call; staged
key files live for one connection. *Locking:* drops the in-memory key;
later reads fail closed. No idle auto-lock timer. *Rotation:* password
change re-wraps only; compromised credentials are changed at the server
and re-saved; master-key rotation is not implemented. *Deletion:*
`/api/cleanup` removes named locations one at a time after
confirmation; deleting a session removes its fields, not the server
credential. *Retention:* nothing expires on a timer. *Backup:*
password-protected export, no plaintext key export; restore needs an
unlocked vault and confirmation. *Incident response:* treat a stolen
config directory as an offline password attack — change the vault
password, rotate every stored credential, rebuild from a clean backup.

### 3. GSSAPI / Kerberos, including Android

Lifecycle context only; not an independent review.

| Asset | Where it lives | Access |
| --- | --- | --- |
| Kerberos credentials (TGT) | OS cache (Linux MIT/Heimdal) or Windows logon session | System library only (`libgssapi_krb5.so.2` via `dlopen`, or SSPI); never stored, copied, or exported. |
| Delegated TGT | Destination server's credential cache | Only if site sets `GSSAPIFwdTGT=1`; off by default. |
| Service principal | `host@<service_host>` or `LogicalHostName` | Per connection. |

| # | Threat | Actors | Control | Residual risk |
| --- | --- | --- | --- | --- |
| T3.1 | Delegation gives a renewable TGT to a hostile server | A3 | `GSSAPIFwdTGT` opt-in per site, off by default; destination settings never enable delegation to the jump. | Enabled sites hand over a replayable credential until TGT expiry. Never enable for a server you do not operate. |
| T3.2 | Authentication without mutual authentication | A5, A7 | Requests `GSS_C_MUTUAL_FLAG\|REPLAY\|INTEG`; refuses the RFC 4462 MIC unless mutual authentication was negotiated. | Fixture evidence only (`cargo xtask live-kerberos-ci`); production KDCs/cross-realm not established. |
| T3.3 | Kerberos key exchange without a host key | A4, A5 | GSSAPI KEX not implemented; pinned host key + `AuthGSSAPIKEX` refused, not ignored. | None; refusal is the control. |
| T3.4 | Wrong principal authenticates to another host | A3, A7 | `LogicalHostName` changes only the service host; network destination unchanged and shown. | Misconfiguration possible; no warning when logical name differs from destination. |
| T3.5 | Android falls back to password auth | A1, A3 | System GSSAPI unavailable; requests fail closed, no fallback. | Kerberos on Android is unsupported, not "degraded". |
| T3.6 | Jump receives destination delegated credentials | A4 | Destination GSSAPI does not apply to the jump; jump authenticates on its own settings. | Jump is still first hop; verify its host key independently. |

**Lifecycle.** *Acquisition:* OS only (`kinit`, Windows logon); SSHBoss
never prompts for a Kerberos password or caches a TGT. *Use:* one
context per SSH connection, closed on disconnect. *Expiry:* KDC
lifetimes; no refresh path — an expired ticket fails authentication and
requires a new connection. *Delegation:* off by default, per-site
opt-in, never enabled by an importer or for the jump; lifetime is the
destination server's responsibility (wait for expiry or destroy it
there). *Persistence:* no Kerberos material in configuration, logs,
backups, or exports. Production-KDC/AD acceptance, cross-realm
behavior, encryption-type coverage, and independent review remain open.

### 4. Temporary S3 session tokens

Stored only when the user keeps them on a saved site (the form offers
the field, retyping a long token is the alternative, and the value is
sealed with the secret key). Export refuses a token: the interchange
format has no field for one.

| Stage | Behaviour | Source |
| --- | --- | --- |
| Entry | Per connection via session dialog or raw `S3SessionToken`; kept as `Zeroizing<String>` | `crates/sshboss-proto/src/s3.rs`, `crates/sshboss-engine/src/url_and_raw.rs` |
| Use | Signed `x-amz-security-token` header on every request (Signature V4) | `S3Session::request` signing path |
| Display | Stripped from session JSON; `has_s3_session_token` instead of the value | `crates/sshboss-service/src/tabs.rs` |
| Save | S3 sessions only; trimmed, ≤4096 bytes, no control characters. Absent field keeps the stored token; empty clears it (remember-switch rule) | `crates/sshboss-service/src/lib.rs` (`/api/sessions/save`) |
| Export | Refused: "the interchange format has no field for a saved S3 session token" | `/api/backup/export` / key export paths |
| Memory lifetime | Zeroized on drop, but held in the `S3Session` while the tab, queued transfer, retained upload capture, or pending conflict decision holds it | `S3Config::session_token`, queue job `Arc<dyn RemoteSession>` |

| # | Threat | Actors | Control | Residual risk |
| --- | --- | --- | --- | --- |
| T4.1 | Token outlives validity on disk | A6 | Opt-in per saved site; vault-sealed store only; export refuses; remember switch clears it. Expired stored tokens fail authentication. | As durable as the vault; crash dump/swap can still contain it. |
| T4.2 | Token leaks to page, log, or argv | A1, A6 | Redacted from session JSON; IPC/in-process only, not argv; `Zeroizing` on drop. | Log redaction not independently reviewed. |
| T4.3 | Token works after tab appears closed | A3, A6 | Closing the tab drops the session and cancels queue work; cleanup removes retained captures. | Pending conflicts/running transfers hold the session until decided/finished. |
| T4.4 | Expired token gives confusing failure | — | Server authentication error; no silent refresh. | Expected: no refresh without the user's credential source. |
| T4.5 | Token used for wrong account/region | A3, A6 | Signing scope from TLS mode, host, port, region, path style, access-key ID; upload state bound to that scope. | Pasting another account's token is not prevented; scope protects state ownership, not intent. |

**Lifecycle.** *Acquisition:* outside SSHBoss (`aws sts assume-role` or
equivalent); no refresh credential held. *Use:* connect-time only, bound
to one tab's session, signed into every request. *Expiry:* STS policy;
SSHBoss does not track or extend it — reopen the tab with a fresh
token. *Revocation:* close the tab, cancel/finish queue work holding
the session, decide/cancel pending conflicts, then revoke at the
identity provider (revoking first is safe: in-flight requests fail).
*Persistence:* opt-in per saved site, in the sealed store next to the
secret key, so an encrypted full backup carries it and an export never
does. Never in logs, argv, or diagnostics; clearing the remember switch
removes it. Refusal paths are host-tested; no live STS acceptance (real
token, expiry, provider interoperability) exists.

### 5. Cross-cutting rules and open items

1. **Fail closed, never fall back.** Refused tunnel, unsupported GSSAPI
   mechanism, unreadable vault, or unstorable token: error, not a
   weaker path.
2. **The local user is the trust boundary.** Controls stop other users,
   remote parties, and accidents, not a local adversary with memory
   access.
3. **Secrets never in argv, and persisted only in the vault.** Kerberos
   never persists. S3 tokens persist only in the sealed store of a site
   the user chose to keep them on, never in an export.
4. **Deletion is user-driven.** No timer expires credentials, sessions,
   or backups; only relays, pending conflict decisions, and staged
   material expire on their own.

Still open (not claimed closed here): independent review of credential
handling, GSSAPI delegation, and log redaction; production-KDC, AD,
cross-realm, and encryption-type acceptance; real Android share-sheet
providers and physical devices; production servers/proxies and
non-library file managers for the tunnel/viewer combinations; master-key
rotation (re-encrypt every stored field) if the vault password itself is
compromised; live STS-token acceptance, including expiry/revocation
after a queued transfer has started.

See also [SSH jump hosts](ssh-tunnels.md), [Android notes](android.md),
[transfers, synchronization and editing](transfers-synchronization-and-editing.md),
and [vault and backup](vault-and-backup.md).

# Key/session backups and the historical OfflineOTP prototype

The current Key/Session Export and Import dialogs use the same encrypted
category document and review/commit flow as full backups. They do not produce
or accept the historical OfflineOTP entry-array format described below.
Export selects sessions and optional managed keys; import reviews included
categories with explicit merge, replace or skip choices. See
[backup portability](backup-portability.md) for the current behavior and its
validation status. There is currently no claim of OfflineOTP interoperability.

## Historical OfflineOTP prototype (not the current backup format)

The following sections describe the earlier experimental codec retained in
`crates/sshboss-engine/src/offlineotp_vault.rs`. They are design history, not
instructions for the current UI, service routes, or shared backup document.

## Encrypted file

The file is named `keys-YY-MM-DD-HH.sshboss` (UTC, ASCII numbers), the
same naming convention as a full backup. Its bytes are:

```
[19-byte ASCII exporting build name: "sshboss-YY-MM-DD-HH"]
[16-byte random Argon2id salt]
[12-byte random AES-GCM nonce]
[ciphertext || 16-byte GCM authentication tag]
```

The password derives a 256-bit AES key using Argon2id v=19 with 64 MiB memory,
three iterations and one lane. AES-256-GCM authenticates the complete header
(build name, salt and nonce). The importing build does not need to match the
exporting build. The decrypted document is UTF-8 JSON using the SSH key and
login entry conventions described below. The password is not saved. The envelope
is distinct from OfflineOTP's existing backup encryption.

## Encrypted backups only

Both import and export require an encrypted backup and a password satisfying
the current password policy. Plain-text backup import and export are not
supported. Full and key/session backups share a filename convention, but their
internal formats remain distinct. Direct saves refuse an existing filename;
rename the existing backup or choose another folder for another export in the
same hour.

## Entry mapping

### SSH keys

An SSH key is an OfflineOTP `SSH_KEY` entry. Its `secret` is padded uppercase
Base32 of the following binary payload (UTF-8 byte counts, big-endian):

```
[u32 public-key byte length][public-key bytes]
[u32 private-key byte length][private-key bytes]
```

Either key may be empty, but not both; each is bounded to 32 KiB. Optional
connection fields use OfflineOTP's `ssh_host`, `ssh_port`, `ssh_username`, and
`ssh_password` properties. `ssh_password` means the server login password, not
the private-key passphrase. SSHBoss never invents or exports a private-key
passphrase as a login password.

### Login records

A login is an OfflineOTP `PASSWORD` entry. Its `secret` is padded uppercase
Base32 of OfflineOTP's `PasswordMaterial` framing:

```
[u32 0x50574431: "PWD1"][u32 field count]
repeat field count times:
    [u32 UTF-8 name length][name][u32 UTF-8 value length][value]
```

The first fields are `url`, `username`, and `password`. SSHBoss-specific fields
use the `sshboss_` prefix so OfflineOTP's existing password-entry model can
preserve them as ordinary additional columns:

- `sshboss_session_json` is the complete portable saved-session record (including
  folder, protocol, remote directory, local directories for dual-local
  sessions, proxy/jump-host configuration and credentials, the saved
  key password, `sudo_password_auto`, alternate host/port/fallback,
  auto-reconnect, S3/FTP/TLS/GSSAPI options, color, note, preset name, and
  `last_used`). Key/certificate file paths and unreadable ciphertext are
  omitted; SSH key material is carried in sibling `SSH_KEY` entries, TLS
  certificate/key material is carried in Base64 metadata columns below, and any
  file-based `pinned_public_key` is normalized to inline `sha256//<base64>`
  SPKI pins. The sensitive session data is protected by the enclosing encrypted
  backup.
  Export refuses settings containing credentials SSHBoss cannot safely restore.
- `sshboss_ssh_key_label` and `sshboss_tunnel_key_label`, when present, identify
  the separate `SSH_KEY` entries carrying the main and jump-host key material
  (including public-only `vaultpub://` or `.pub` keys).
- `sshboss_ca_cert_b64`, `sshboss_tls_cert_b64`, and `sshboss_tls_key_b64`, when
  present, carry Base64-encoded CA bundle (`ca_certificate_file` +
  `ca_certificate_dir`), TLS client certificate (`tls_certificate_file` /
  `certificate`), and TLS client private key (`tls_certificate_key_file`) bytes
  (up to 384 KiB raw bytes each).
- `sshboss_cached_hostkeys_b64`, when present, carries Base64-encoded
  `sshhostkeys` entries scoped strictly to the session's own SSH primary,
  alternate, and jump-host endpoints.
- `sshboss_transfer_preset_b64`, when present, carries the Base64-encoded
  `transfer-presets.ini` section for a custom transfer preset named by the
  session.

This lets OfflineOTP retain connection context and a later importer
reconstruct SSHBoss sessions without requiring OfflineOTP to interpret SSHBoss's
settings today. On import, SSHBoss writes private SSH key material (`keys/<id>.key.vault`,
`vaultkey://<id>`), public-only SSH keys (`keys/<id>.pub`, `vaultpub://<id>`),
and TLS CA/certificate/key blobs (`keys/<id>.tls.vault`, `vaulttls://<id>`) to
fresh owner-only files inside its config directory and never trusts a file path
from the backup. Field names are unique case-insensitively; at most 64 columns
and 512 KiB per field are accepted, with a 4 MiB encoded payload limit per entry.

The generic OfflineOTP `SSH_KEY` and `PASSWORD` entries remain useful on their
own: users can inspect/copy stored keys and credentials in OfflineOTP even
before its SSHBoss-specific importer is implemented. OTP-only clients may keep
the encrypted file as a backup but will not make SSH credentials usable until
they implement this importer.

The writer and reader enforce OfflineOTP's 16 MiB document and 2,000-entry
limits. A bad password, tag, or malformed credential entry rejects the import;
there is no partial import. Ordinary OTP, note, email, and password-archive
entries in a broader OfflineOTP backup are ignored by the credential importer.
Password rows with an unsupported non-empty URL are counted as ignored; rows
without a URL import as incomplete SFTP sessions that can be edited in SSHBoss.

## HTTP endpoints

- `POST /api/vault/export` with `{ "password": string, "sessions": [string] }`.
  `sessions` selects the saved sessions to export; omitting it exports all.
  The password must satisfy the current policy. The response includes
  `filename`, `data_base64`, and `entry_count`. The encrypted file is named
  `keys-YY-MM-DD-HH.sshboss`. Export rejects unreadable session secrets rather
  than producing a partial file.
- `POST /api/vault/scan` with `{ "password": string, "data_base64": string }`
  and answers with the sessions a backup contains, each marked with
  `has_password` / `has_key_passphrase` / `has_ssh_key` / `exists_in_store`.
  Secret material is never returned to the page. Used to render the import
  tick-list.
- `POST /api/vault/import` with `{ "password": string, "data_base64": string,
  "replace": bool, "sessions": [string] }`. `sessions` selects which backup
  sessions are imported (non-empty when present; omitting it restores
  everything). The common encrypted header includes an informational exporting
  build name; the backup password is required. `replace` overwrites same-named saved sessions but never
  touches sessions outside the selection.

## Security and compatibility

This is a portable backup, not a live synchronizing vault. Treat the file as
sensitive, transfer it securely, use a unique high-entropy passphrase, and verify a test
import before deleting the source data. A weak passphrase is vulnerable to
offline guessing. The passphrase does not protect credentials while SSHBoss or
OfflineOTP is unlocked. The existing SSHBoss full-configuration backup is a
separate format and is not this interchange format.

The inner entry encoding follows OfflineOTP's `VaultJson`, `EntryJson`,
`SshKeyMaterial`, and `PasswordMaterial` conventions. The outer encrypted
format is SSHBoss-specific and requires an OfflineOTP-side Argon2id reader
before these files can be exchanged. OfflineOTP also needs its SSHBoss-specific
import-and-session reconstruction UI and end-to-end tests.

Local folders are not saved for remote sessions. Any local folder in an older
remote-session backup or supplied with a remote connection is ignored; the
receiving device uses its local default.
Local-only sessions retain their saved folders. On vault unlock, SSHBoss removes
old remote local folders from the saved session store; imports and exports strip
them as well.

# Android

Android is a thin native host around the shared Rust backend: the
WebView host, the SAF-backed file provider, and the application
identity. All transfer, vault, and session logic lives in the shared
crates and is identical to desktop.

## Build and identity

The native host (`crates/sshboss-tauri/src/android.rs`) is compiled
only for `target_os = "android"` with the `native-shell` feature. It
starts the shared service on loopback and loads the embedded frontend
in the system WebView. The application ID is
`com.fairuniversal.sshboss`, the minimum SDK is 26, and the activity is
configured for config changes so rotation does not restart the WebView.

## Storage

Android file access goes through the Storage Access Framework, not raw
paths. The native bridge resolves a tree URI into document IDs before
any operation; every SAF operation (list, stat, read, write, mkdir,
delete, rename) resolves through parent listings before touching the
provider, so a stale or foreign document URI is never acted on
directly. Writes are staged through the provider's child-document
creation and then committed; a failed write leaves no partial file
visible. Granted folders persist across reboots and are revalidated on
use; a revoked grant fails closed rather than falling back to a raw
path. WebView downloads require device verification. Transfer-safety
rules for granted folders (no atomic publication, no verified resume,
no moves) are in [transfer safety](transfer-safety.md).

## Biometric vault unlock

Android 9 and later can use a biometric prompt as an alternative to
typing the local vault password. It is a convenience gate, not a
separate vault or a weaker path: it seals the vault credential with a
key in the Android Keystore and requires a successful biometric
authentication before the credential is released to the native service
— never to the WebView.

The Site Manager / settings flow offers **Enable biometric unlock on
this device**. It is disabled by default. Enabling it requires
unlocking the vault with the password first, then completing the
biometric prompt. The sealed copy is stored only on that device; it is
not part of a backup and does not travel with an exported vault.
Disabling removes the sealed copy; the vault password is unchanged and
remains required on devices without the gate. Cancellation, lockout,
key invalidation (for example after adding or removing a biometric),
or a removed biometric all require the vault password. A restored
backup does not restore the gate; the user must opt in again.

- Android 11+ requires a strong biometric (fingerprint or face) with a
  Keystore-backed AES-GCM key.
- Android 9 and 10 use the `CryptoObject` path with the same
  Keystore-backed key.
- Android 8 and devices without a biometric fall back to the password
  only.
- There is no iOS implementation; iOS users always type the vault
  password.

Biometric unlock never bypasses the vault: a locked vault still fails
closed, and the password remains the only way to unlock after the gate
is removed or the device is wiped of Keystore state.

## Deep links and shares

The manifest registers an intent filter with `DEFAULT` and `BROWSABLE`
categories for exactly the schemes in `url_registration::SCHEMES`
(`sftp`, `ssh`, `scp`, `ftp`, `ftps`, `ftpes`, `dav`, `davs`, `webdav`,
`webdavs`, `s3`). It never includes `http` or `https`. Incoming
intents are queued by the Kotlin activity and drained by the Rust host,
which persists the URI into an owner-only `0600` atomic state file in
`Activity.dataDir`; `sshboss_take_launch_url` returns the first accepted
URL and acknowledges it, leaving a second staged URL for the next call.
The UI shows a review-before-connect dialog before any connection is
attempted.

The share sheet stages a selection for confirmation; nothing is
transferred until the user confirms. A selection is capped at 100 items
and 512 MiB; a failure removes the whole batch rather than leaving a
partial selection. Unsupported URI schemes fail the batch. The Rust
host persists a `0600` atomic state file outside `config/` and uses a
peek/publish manifest so the WebView can preview the selection before
any transfer starts. Delivery is not transactional: process death can
orphan staged files, a crash during a claim can leave a manifest
without its batch, an acknowledgement failure can duplicate a
delivery, cache eviction can remove staged content before the user
confirms, and a provider can revoke access before the batch is read.
`sshboss_handle_share_intent` reports manifest failure rather than
claiming success. Automatic uploads use the `/api/shell/consume`
endpoint, not the native-drop conflict dialog.

## Desktop drops and URI activation

The desktop host receives dropped files and URIs through the Tauri
`transformCallback` mechanism. The callback returns a numeric handle
that the JS side uses to fetch the drop payload. The host converts the
physical drop coordinates to CSS pixels before dispatching, so the
focused pane fallback is in the same coordinate space as the DOM. If
the drop lands on a pane, that pane is used; otherwise the currently
focused pane receives it.

The path list is authoritative: the first path is never re-added from
the legacy `source_path` field. Path names with leading or trailing
whitespace are refused. Unsupported paths and symlinks are refused
rather than followed. A failed multi-item upload staging removes the
whole private batch, so a partial drop cannot be retried piecemeal.
Local-pane copies and SAF URI drops read the whole file into memory;
other uploads stream in 64 KiB chunks. There is no proof of real OS
drag behavior; that remains manual.

## Evidence

CI covers the native host behavior: desktop drops, URI activation and
batch cleanup; an Android-emulator deep-link and share-sheet smoke;
and Windows native-window drop and activation checks. See
[security](security.md) for the vault and Kerberos threat models, and
[vault and backup](vault-and-backup.md) for the container and backup
formats.

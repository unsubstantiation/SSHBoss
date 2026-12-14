# Capabilities and Verification Overview

SSHBoss is a native multi-protocol Commander and remote-session client built in
Rust and Tauri (`crates/sshboss-*` and `ui/`), shipping for Linux, Windows, and
Android.

## Supported Protocols

- **SFTP & SCP (`crates/sshboss-proto`, `crates/sshboss-engine`)**: SSH2
  host-key verification, public-key and vault-key authentication (`vaultkey://`),
  keyboard-interactive / OTP challenges, GSSAPI/Kerberos (`gssapi-with-mic` on
  Linux/Windows), SSH jump hosts and SOCKS/HTTP CONNECT proxies, remote directory
  browsing, permissions/symlinks, server-side copy/move, and guarded `.filepart`
  transfers.
- **FTP & FTPS (`crates/sshboss-proto/src/ftp.rs`)**: Explicit (`AUTH TLS`) and
  implicit FTPS, TLS session resumption, SPKI certificate pinning, client TLS
  certificates (`vaulttls://`), passive/MLSD listings, and ASCII/binary transfers.
- **WebDAV & WebDAVS (`crates/sshboss-proto/src/webdav.rs`)**: `PROPFIND` /
  `PROPPATCH`, RFC 4918 write locks (`If` tokens), `ETag` conditional writes
  (`If-Match` / `If-None-Match`), server-side `COPY`/`MOVE`, and byte-range
  resume.
- **Amazon S3 (`crates/sshboss-proto/src/s3.rs`)**: AWS Signature Version 4,
  bucket and prefix listings, object versioning (`versions`, version download,
  restore, and delete), conditional writes, server-side copy, and journaled
  multipart checkpoint machinery with storage-class, ACL, and SSE/KMS headers.
  GUI upload resume is currently refused; see [resume safety](transfer-resume-safety.md).
- **Interactive Shells, Mosh & Remote Desktop (`crates/sshboss-terminal`,
  `crates/sshboss-service`)**: Embedded VT terminal emulator, Mosh UDP state
  synchronization (`crates/sshboss-proto/src/mosh.rs`), an experimental
  [in-app RDP viewer](rdp.md) with direct and SSH-routed connections, and an
  experimental built-in X2Go KDrive viewer. NX3 is unsupported; see
  [X2Go rendering](x2go-rendering.md).

## Security, Vault, and Portability

- **Encrypted Local Container (`docs/local-credential-vault.md`,
  `docs/application-container-primitive.md`)**: Saved sessions, workspaces,
  known host keys, and imported SSH/TLS keys are sealed inside an Argon2id +
  AEAD container, with Android Keystore / BiometricPrompt hardware wrapping on
  Android and owner-only ACLs (`0700` / Windows `OW` DACL) on desktop.
- **Portable Backups & Session Interchange (`docs/backup-portability.md`,
  `docs/full-backup-restore-transaction.md`)**: Cross-OS encrypted full backups
  with crash-safe transactional restore journals, plus OpenSSH config, FileZilla,
  rclone, known_hosts, and OfflineOTP vault import/export.
- **Transfer Safety & Synchronization (`docs/transfer-safety.md`,
  `docs/synchronization-editing.md`)**: Conflict-checked transfer queue with
  pause/cancel/retry/priority controls, one-way and two-way directory
  synchronization, Keep-Up-To-Date directory watching, transfer presets, and
  built-in conflict-checked remote text editing.

## Verification Suites and Repository Gates

CI workflows (`.github/workflows/`) exercise:

1. **Frontend Typecheck, Bundle, and UI Suites**: `npm --prefix ui test`
   (`tsc --noEmit`, deterministic `ui-build`, controller `.test.mjs` suites,
   `ClientTest.cjs`, and `LocalizationTest.cjs`).
2. **Rust Workspace Unit & Loopback Protocol Suites**: `cargo test --locked`
   across all workspace crates against in-process loopback SFTP, SCP, FTP/FTPS,
   WebDAVS, S3, and SOCKS5/HTTP proxy servers (`crates/sshboss-test-support`),
   plus isolated MIT Kerberos + OpenSSH (`cargo xtask live-kerberos-ci`) and
   X2Go KDrive integration.
3. **Packaged Desktop & Android Emulator Smokes**: Debian `.deb` lifecycle,
   Wayland (`weston`) and X11 (`xvfb` + `openbox`) window/URI/file-manager
   smokes, Windows packaged WebView2/Explorer/URI/listener smokes, and Android
   packaged debug/signed-release APK emulator smokes (SAF grants, Keystore
   biometrics, share intents, and WebView debugging probes).
4. **Repository Gates (`cargo xtask`)**: `update-translations --check`,
   `check-shared-frontend`, `check-repo-hygiene`, `check-wayland-compatibility`,
   `check-ci-test-execution`, and `check-xml-schema`.

For a more detailed evidence and limitations audit, see [verification audit](verification-audit.md).

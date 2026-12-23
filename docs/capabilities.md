# Capabilities and verification

SSHBoss is a Tauri application with a Rust service and shared TypeScript UI. It targets Linux, Windows, and Android. Desktop and Android share the UI and most application logic; a Kotlin bridge exposes Android framework APIs. The native GUI and some viewers remain experimental—see the platform-specific limitations below.

## Protocols and viewers

- **SSH, SFTP, and SCP:** host-key verification, password/public-key and keyboard-interactive authentication, jump hosts and supported proxies, file operations, terminal, and guarded transfers. GSSAPI/Kerberos is supported on Linux and Windows. See [SSH tunnels](ssh-tunnels.md) and [transfer safety](transfers-synchronization-and-editing.md).
- **FTP and FTPS:** explicit and implicit TLS, passive listings, and ASCII/binary transfers. See [transfer safety](transfers-synchronization-and-editing.md) for overwrite and resume limits.
- **WebDAV and WebDAVS:** file operations, conditional writes, and server-side copy/move where supported. Resume and editor safety depend on server validators; see [transfer safety](transfers-synchronization-and-editing.md).
- **Amazon S3:** Signature V4, object and version operations, conditional writes, copy, and multipart transfers. GUI upload resume is not enabled; see [transfer safety](transfers-synchronization-and-editing.md#resume).
- **Remote access:** an experimental in-app RDP viewer supports direct and SSH-routed connections. The X2Go KDrive viewer is experimental; NX3 is unsupported. See [RDP](rdp.md) and [X2Go rendering](x2go-rendering.md).

## Storage and platform support

The application stores credentials and session data in an encrypted local vault. Portable backup and restore are supported; see [vault and backup](vault-and-backup.md).

Android uses the system WebView, Android Keystore integration, document-provider grants, and share intents. CI compiles the Android target and builds/verifies the signed release APK on `master`, but does not run Android emulator or physical-device runtime tests. Android behavior that depends on a real device or third-party document provider therefore needs separate verification; see [Android](android.md).

## Verification

The pull-request workflow runs the Rust and UI suites on Linux, the engine and platform tests on Windows, compile checks of the GUI crate for Windows and Android, and a dependency audit. The repository checks are part of the Rust suite. Workflows triggered on `master` additionally build, smoke-test and package the Linux and Windows applications, build and verify the signed Android APK, and run focused integration suites such as X2Go, xrdp and backup portability. Exact triggers and coverage can change; consult [`.github/workflows`](../.github/workflows/) for the current source of truth.

For local checks:

```sh
npm --prefix ui test
cargo test --locked --workspace --all-targets
cargo xtask check-repo-hygiene
```

<p align="center"><img src="logo/sshboss-mark.png" alt="SSHBoss logo" width="160" /></p>

# SSHBoss

SSHBoss is an experimental, noncommercial file-transfer client for Linux, Windows
and Android: local and remote panes, saved sites, a transfer queue,
synchronization, a remote editor, an SSH terminal and a Linux server monitor.

**It is not ready for production transfers.** A failed or cancelled transfer can
leave partial files or duplicates. Read [transfers](docs/transfers.md) before you
move, mirror or delete anything important.

| Protocol | Support |
| --- | --- |
| SSH, SFTP, SCP | Keys, passwords and jump hosts |
| FTP, FTPS | Explicit and implicit TLS |
| WebDAV, Amazon S3 | Conditional writes, server-side copy |
| RDP, X2Go (KDrive, NX) | Built-in viewers, experimental |

## Documentation

| Page | Covers |
| --- | --- |
| [Transfers](docs/transfers.md) | Overwrite, resume, move, synchronization, editing, presets |
| [Connections](docs/connections.md) | Jump hosts, OpenSSH import, alternate address, reconnect |
| [Vault and backup](docs/vault-and-backup.md) | Passwords, keys, moving, recovery, backups |
| [Security](docs/security.md) | What is protected, and what is not |
| [Remote desktop](docs/remote-desktop.md) | RDP and X2Go |
| [Server monitor](docs/server-monitor.md) | Metrics, alerts, custom commands |
| [Automation](docs/automation-channel.md) | Driving the window from scripts |
| [Android](docs/android.md) | Files, biometrics, building, signing |
| [Building and releasing](docs/build-and-release.md) | Linux package, Windows links, versions, CI |
| [Localization](docs/localization.md) | Languages and translation |

## Run

Extract `sshboss-windows-YY-MM-DD-HH.zip` or `sshboss-debian-YY-MM-DD-HH.zip` to a
**writable folder you trust** and run `sshboss/sshboss-gui` (`.exe` on Windows).
There is no installer. Windows needs the WebView2 runtime; Linux needs
[a few libraries](docs/build-and-release.md#debian-and-portable-linux). Keep the
WebView up to date. The Android build needs WebView 139 or newer
(see [docs/android.md](docs/android.md)).

The first start creates the vault `sshboss.dat` beside the executable. Keep them
together and back the vault up. (An installed build in a read-only location
with no vault beside it yet keeps it in a `vault` subdirectory of the
configuration directory instead.)

Other settings live in `~/.config/sshboss` (Linux), `%APPDATA%\SSHBoss` (Windows)
or app-private storage (Android); `SSHBOSS_CONFIG_DIR` overrides the location.
**Actions** in the top bar, or Ctrl+Shift+P, searches every command.

```sh
sshboss-gui                                  # open the window
sshboss-gui URL                              # review a session URL, then connect
sshboss-gui --install-shell-integration      # per-user "Upload with SSHBoss"
sshboss-gui --uninstall-shell-integration
sshboss-gui --install-url-handlers           # Windows only
sshboss-gui --uninstall-url-handlers         # Windows only
sshboss-gui --shell-upload FILE...           # stage files for upload; must come last
```

`--help` lists the rest. The upload action works in Dolphin, GNOME Files, Nemo and
the Windows *Send To* menu; it only stages files — you confirm in the window.

## Build

Install Rust 1.100.1 and Node.js 26 with npm, plus:

- **Debian:** `pkg-config cmake libwebkit2gtk-4.1-dev libgtk-3-dev
  libayatana-appindicator3-dev librsvg2-dev libdbus-1-dev libasound2-dev`
  (optional runtime: `fprintd` for fingerprint unlock)
- **Windows:** MSVC build tools and the WebView2 runtime

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --locked --release -p sshboss-tauri --features native-shell
```

Result: `target/release/sshboss-gui`. To test:

```sh
cargo test --locked --workspace --all-targets
npm --prefix ui test
```

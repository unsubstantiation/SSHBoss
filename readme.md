<p align="center"><img src="logo/sshboss-mark.png" alt="SSHBoss logo" width="160" /></p>

# SSHBoss

SSHBoss is an experimental, noncommercial file-transfer client for Linux, Windows
and Android. It has local and remote panes, saved sites, a transfer queue,
synchronization, a remote editor, an SSH terminal and a Linux server monitor.

**It is not ready for production transfers.** A failed or cancelled transfer can
leave partial files or duplicates. Read [transfers](docs/transfers.md) before you
move, mirror or delete anything important.

| Protocol | Support |
| --- | --- |
| SSH, SFTP, SCP | Keys, passwords, jump hosts, Kerberos on Linux and Windows |
| FTP, FTPS | Explicit and implicit TLS |
| WebDAV, Amazon S3 | Conditional writes, server-side copy |
| RDP, X2Go (KDrive) | Built-in viewers, experimental |

## Documentation

| Page | Covers |
| --- | --- |
| [Transfers](docs/transfers.md) | Overwrite, resume, move, synchronization, editing, presets |
| [Connections](docs/connections.md) | Jump hosts, Kerberos, OpenSSH import, alternate address, reconnect |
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
**writable folder you trust**, and start `sshboss-gui` in `sshboss/`. There is no
installer. Windows needs the WebView2 runtime; Linux needs
[a few libraries](docs/build-and-release.md#debian-and-portable-linux). Keep the
WebView up to date: SSHBoss needs ES2025.

The first start creates the vault `sshboss.dat` beside the executable. Keep them
together and back the vault up.

Other settings are in `~/.config/sshboss` on Linux, `%APPDATA%\SSHBoss` on Windows
and private storage on Android. `SSHBOSS_CONFIG_DIR` changes the location.

**Actions** in the top bar, or Ctrl+Shift+P, searches every command.

```sh
sshboss-gui                                  # open the window
sshboss-gui URL                              # review a session URL, then connect
sshboss-gui --install-shell-integration      # add "Upload with SSHBoss" for this user
sshboss-gui --uninstall-shell-integration
sshboss-gui --install-url-handlers           # Windows only
sshboss-gui --uninstall-url-handlers         # Windows only
sshboss-gui --shell-upload FILE...           # stage files for upload; must come last
```

`--help` lists the rest. The upload action works in Dolphin, GNOME Files, Nemo and
the Windows *Send To* menu. It only stages files; you confirm the upload in the
window.

## Build

Install Rust 1.100.1 and Node.js 26 with npm. You also need:

- **Debian:** `pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev
  libayatana-appindicator3-dev librsvg2-dev libdbus-1-dev libasound2-dev`
  (plus the optional `fprintd` runtime package for fingerprint unlock)
- **Windows:** the MSVC build tools and the WebView2 runtime

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --locked --release -p sshboss-tauri --features native-shell
```

The result is `target/release/sshboss-gui`. To test:

```sh
cargo test --locked --workspace --all-targets
npm --prefix ui test
```

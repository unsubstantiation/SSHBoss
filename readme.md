<p align="center"><img src="logo/sshboss-mark.png" alt="SSHBoss logo" width="160" /></p>

# SSHBoss

SSHBoss is an experimental, noncommercial graphical file-transfer client for
Linux, Windows and Android. Its Tauri application uses an in-process Rust
service.

The Commander provides local and remote panes, saved sites, a transfer queue,
synchronization, editing and an SSH terminal. A multi-server monitor provides
Linux telemetry over SSH ([monitor limitations](docs/server-monitor.md)).
The built-in [RDP viewer](docs/rdp.md) and X2Go viewer are experimental.
CI exercises RDP against xrdp directly and through SSH; Windows RDP and
physical Android still need verification.

Use **Actions** in the top bar (or Ctrl+Shift+P outside input fields and the
terminal) to search the application's menus or browse them by category. Actions
operate on the current session and selection; platform-specific commands appear
only when available. The regular menus and Commander shortcuts remain available.

## Settings directory

Configuration lives in `~/.config/sshboss` on Linux, `%APPDATA%\SSHBoss` on
Windows and the app's private storage on Android, and `SSHBOSS_CONFIG_DIR`
overrides it. A build released under this program's earlier name looked for a
differently named directory and nothing reads that one: recreate your sites, or
move the directory to the new location. Copied-in files keep their site
definitions, but passwords stored by an earlier build carry the old token format
and cannot be decrypted, so those are asked for again.

## Transfer safety

- Transfers and directory operations have protocol-specific restrictions.
  Failed or cancelled operations can leave partial files, trees, temporary
  objects or duplicates; directory merges and cross-server moves are not
  transactional. Use trusted local destination directories.
- WebDAV/S3 verified download resume relies on server-enforced conditions.
  FTP/SFTP resume is refused unless explicitly approved as best-effort: neither
  protocol pins an atomic source snapshot. Upload resume and verified resume to
  Android granted folders are unsupported. See [resume safety](docs/transfers-synchronization-and-editing.md#resume).
- FTP/FTPS uploads require an explicit rename-race warning: a competing target
  may be overwritten, and a temporary file can remain. Never use this mode when
  no-clobber guarantees are required. SFTP/FTP interrupted uploads are not
  blindly deleted by pathname. WebDAV/S3 conditional writes depend on server
  enforcement; an unchanged ETag is not necessarily a unique version.
- An S3 conditional upload is one buffered PUT up to 16 MiB, multipart above
  that; append, resume and anything over the 5 TiB object maximum are
  refused. Interrupted multipart uploads may leave remote parts; configure a
  lifecycle rule for abandoned uploads.

See [transfer details](docs/transfers-synchronization-and-editing.md) for protocol and cleanup
boundaries, and [capabilities and verification](docs/capabilities.md) for
supported protocols and CI test coverage.

## Build the desktop application

Install Rust 1.100.1 and Node.js 26 with npm. CI uses npm 12.2.3.
The repository pins Rust 1.100.1 for rustup users and CI. On Linux also install the Tauri system dependencies (on Debian: `pkg-config libwebkit2gtk-4.1-dev
libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev`). On Windows, the
MSVC build tools and the WebView2 runtime. From the repository root:

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --locked --release -p sshboss-tauri --features native-shell
```

The workspace `Cargo.lock` is committed and CI uses locked Cargo build and test
commands, so dependency resolution cannot silently drift; update
dependencies by regenerating the lockfile with cargo and committing the
result ([resolution policy](docs/build-and-release.md#dependency-locking-and-reproducible-builds)).

Run `target/release/sshboss-gui` (Linux) or `sshboss-gui.exe` (Windows) from a
**writable, trusted directory** — no installation; `chmod +x` on Linux if
needed. The frontend is embedded; WebKitGTK or WebView2 is still required. It targets
ES2025 JavaScript and requires a WebView with ES2025 support; esbuild does not
polyfill missing built-in APIs. Keep the operating system and WebView runtime
updated. Android uses the system WebView, which must also support ES2025 even
on devices meeting the minimum Android version. A fresh launch creates the vault `sshboss.dat` and its sidecar lock
`sshboss.dat.lock` beside the executable, plus sometimes temporary encrypted
files; keep the vault with the executable, and back it up separately. The
application never changes that directory's permissions: do not use one writable
by untrusted users or run as administrator to bypass a permissions error. Other
integration and temporary files use the normal user configuration directory.
Windows CI provides `sshboss-windows-YY-MM-DD-HH.zip`; Linux CI provides
`sshboss-debian-YY-MM-DD-HH.zip`. Extract either to a trusted writable
folder. The application is inside `sshboss/`; on Linux start
`sshboss-gui`, keeping `sshboss-gui.bin` beside it. The launcher reports
missing shared libraries through a desktop dialog when available, or stderr
otherwise. Older published single-file releases do not include the launcher.

The binary's whole command line, as `--help` prints it:

```sh
sshboss-gui                                  # open the window (the default)
sshboss-gui --install-shell-integration      # add "Upload with SSHBoss" for this user
sshboss-gui --uninstall-shell-integration    # remove exactly what install wrote
sshboss-gui --install-url-handlers           # Windows only: offer as a URL handler
sshboss-gui --uninstall-url-handlers         # Windows only: remove that registration
sshboss-gui --shell-upload FILE...           # what the action runs; stages, then exits
sshboss-gui URL                              # review a session URL before connecting
```

On Linux the install writes a Dolphin service menu, a GNOME Files script and a
Nemo action into the XDG data directory; on Windows an Explorer *Send To*
shortcut. The URL-handler flags are Windows only and exit non-zero elsewhere;
`--shell-upload` consumes every following argument, so it must come last. A
right-click only stages the selection — nothing is transferred — and the running
window or the next launch offers it for confirmation. See [Windows URL
handlers](docs/windows-url-handlers.md).

Run `cargo test --locked --workspace --all-targets` and `npm --prefix ui test`. On
Linux, `cargo xtask install-linux` installs the native GUI executable, desktop
entry and icons, defaulting to `~/.local`; that `bin` directory must be writable and
trusted because it is the executable's application directory. Explicit `--prefix`
and `--destdir` flags still stage; system-owned locations such as `/usr/bin` are not
supported for normal vault use — use the portable executable in a writable
folder ([Debian notes](docs/build-and-release.md#debian-and-portable-linux)). The app's version is a build stamp,
`YY-MM-DD-HH` in AKST, not a release counter
([build and release notes](docs/build-and-release.md#versioning)).

## Android

The Android target declares API 26 as its minimum and uses the system Tauri
WebView with the same Rust backend. The WebView must support ES2025; a device
meeting the Android API minimum can still have an outdated WebView. Pull-request
CI checks the Android Rust target, but does not run Android emulator or physical
device runtime tests. On `master`, CI builds and verifies the signed release APK
and uploads it as an artifact. See [docs/android.md](docs/android.md) for build,
signing, storage, and runtime limitations, including non-durable background
transfers.

## Continuous integration

The pull-request workflow runs on pull requests targeting `master` and is kept
to test suites and compile checks. Release builds, GUI smoke tests, and the live
KDrive and xrdp sessions wait for the merge. The Debian, Windows, Android,
backup-portability, X2Go, and xrdp workflows run on pushes to `master`; some
also declare `workflow_dispatch`. On `master`, Linux and Windows
jobs build and upload portable bundles, while Android builds, verifies, and
uploads the signed APK. The Debian `.deb` is tested but not published. No
workflow creates a GitHub Release. Android CI does not install the APK on an
emulator or run app runtime tests. See [capabilities and verification](docs/capabilities.md)
for the current coverage summary and `.github/workflows/` for workflow details.

## Historical material

Older parity reports and live-test harnesses may describe previous architectures
and are not current instructions for the native application.

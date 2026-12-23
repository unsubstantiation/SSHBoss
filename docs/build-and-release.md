# Building and releasing

## Debian and portable Linux

**The native application is experimental and not ready for production transfers.**
See [transfer safety](transfers-synchronization-and-editing.md).

The portable Linux download is `sshboss-debian-YY-MM-DD-HH.zip`. Extract it to a
writable, trusted folder and start **`sshboss/sshboss-gui`**; keep `sshboss-gui.bin`
beside it. The launcher checks the native executable's shared libraries and,
when a desktop dialog tool is available, explains missing dependencies before
starting. If no supported dialog or notification tool is installed, errors go
to the terminal instead. File-manager behavior for executable scripts varies;
if double-click opens the script as text, run `./sshboss-gui` in a terminal.

On each start the launcher adds or refreshes a per-user menu entry
(`~/.local/share/applications/sshboss.desktop`) that points at this folder, so
SSHBoss can be pinned. It does not add one when a system-installed entry exists.

The vault `sshboss.dat` is created beside the executable on setup. Keep it
with both application files when moving the folder and make a separate backup;
the folder must not be writable by untrusted users. No root privileges are
needed to run SSHBoss. Older single-file downloads do not include the launcher.
See the [README](../README.md#build-the-desktop-application).

`cargo xtask install-linux` installs per-user under `~/.local` by default;
the executable directory must remain writable and trusted. The Debian
packaging recipe is retained for build and lifecycle testing, but its
system-wide `/usr/bin` installation cannot create the adjacent vault as an
ordinary user. **It is not a supported runnable installation and is not
published as a release artifact.** Do not run it as root or change
system-directory permissions; use a portable copy instead. CI uploads the
portable Linux executable separately.

The file-manager actions are optional per-user integration and do not transfer
files without confirmation. The CI headless Weston smoke observes a configured
and committed toplevel, not interactive rendering; package upgrade testing uses
a synthetic same-payload version, not a historical release.

The current CI workflow builds and smoke-tests a portable executable on Debian 12 (Bookworm) against its glibc 2.36 runtime. The executable also requires system WebKitGTK 4.1, GTK 3 and other shared libraries; it is not a statically linked or self-contained package. The CI smoke creates and reopens a vault as an unprivileged user. If extraction or a file manager strips executable permissions, run `chmod u+x sshboss-gui sshboss-gui.bin` before opening the launcher. The executable and its vault belong in a user-writable, trusted directory, not a system-owned installation path.

On Debian 12 or 13, install the WebKitGTK and desktop runtime libraries through the
package manager (package names may differ on other distributions):

```sh
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2
```

If launching from the file manager appears to do nothing, run `./sshboss-gui`
from a terminal in its directory to see launcher and WebKit errors. Check the
executable permission, available libraries and CPU architecture before changing vault permissions. For a trusted executable, `ldd ./sshboss-gui.bin` reports missing shared libraries or an incompatible glibc; `uname -m` and `file ./sshboss-gui.bin` help identify architecture mismatches. Keep the existing vault and lock together; do not replace an existing vault with an empty file or start the app as root.

## Dependency locking and reproducible builds

### Dependency resolution

The repository commits a workspace `Cargo.lock`. CI uses locked Cargo commands; `cargo xtask run-cargo-ci` adds `--locked` where needed, and repository-hygiene checks guard the lockfile and command usage. A dependency change should regenerate the lock with Cargo, review the diff, and commit it. Builds fail rather than silently changing the committed graph.

Some build workflows upload a `cargo-resolution` artifact containing the lockfile and metadata such as its digest, commit, run, and tool versions. `cargo xtask review-cargo-resolutions` compares captured package graphs and checks report consistency. It is an offline review aid—not a complete Cargo parser, dependency-source or license audit, checksum verification against downloaded crate contents, or reproducibility proof. Equal graphs do not establish that dependencies are safe or that builds are identical.

### Build reproducibility

CI sets `SOURCE_DATE_EPOCH` to the source commit's timestamp for version stamping. This makes the displayed build stamp deterministic for that commit; it does not make the resulting binaries reproducible. Toolchains, SDKs, build paths, signing, packaging, and other inputs may still affect output.

The repository does not claim bit-for-bit reproducibility. Establishing that would require comparing outputs from isolated clean builds of the same commit, lockfile, and pinned toolchains, then accounting for any differences (including signing and packaging). A committed lockfile pins dependency resolution; it is not a supply-chain or build certification.

Useful checks:

```sh
cargo metadata --locked
cargo test --locked --workspace --all-targets
cargo build --locked --release -p sshboss-tauri --features native-shell
cargo xtask check-repo-hygiene
```

## Versioning

SSHBoss's version is the **date of the build**. The arbitrary `0.1.0` (crate,
frontend) and `1.0-7` (Debian package) numbers are gone.

### What a user sees

The version shown in the app - the line in the Help dialog - is
`YY-MM-DD-HH`, for example `26-11-16-11`: the build's Alaska
Standard Time (UTC-9, fixed; AKST does not observe daylight saving), at hour
precision. It is stamped into the frontend by
`cargo xtask ui-build` (`window.SSHBossBuildVersion`), which is bundled into
every host of the page: the desktop window and the Android app.

`SOURCE_DATE_EPOCH`, when set, pins the instant for reproducible builds;
otherwise the clock at build time is used. CI sets it to the commit timestamp,
so CI stamps represent that instant rather than the actual build time.

### What a package carries

Ecosystems disagree about version grammars, so the same date is rendered
per carrier - all derived from one scheme, checked by
`cargo xtask check-build-version`:

| Carrier | Form | Example |
| --- | --- | --- |
| App (Help dialog) | `YY-MM-DD-HH` (AKST) | `26-11-16-11` |
| Cargo workspace / Tauri bundle / frontend | date-based semver `YYYY.M.D` | `2026.11.15` |
| Debian package | the same date plus `HHMM`, dots only, no hyphens (Debian's single hyphen is unused) | `2026.11.15.1950` |

The committed `Cargo.toml`, `tauri.conf.json`, `ui/package.json`,
`ui/package-lock.json` and `debian/changelog` carry the
migration's date; builds made from that source share it. The *displayed*
build stamp is per build, not per commit.

Semver forbids leading zeros, which is why the crate/frontend/bundle
versions are date-only; the Debian package version retains its separate minute
precision. These are package metadata rather than the displayed build stamp;
changing them to a hyphenated timestamp would break their version grammars or
package ordering.

### Bumping for a release

Regenerate the committed carriers on the day of the release:

    date -u -d '-9 hours' '+%Y.%-m.%-d'   # semver date, AKST

and prepend a `debian/changelog` entry with the same date plus `HHMM`, dots
only. `cargo xtask check-build-version` checks that the carriers agree.

Public CI downloads use the same commit-derived build stamp as the application,
using `sshboss-android-YY-MM-DD-HH.apk`,
`sshboss-windows-YY-MM-DD-HH.zip`, and
`sshboss-debian-YY-MM-DD-HH.zip`. Both desktop ZIPs contain the
application under `sshboss/`.

Builds stamped within the same AKST hour have the same displayed version and
artifact names; the stamp does not uniquely identify a commit or build.

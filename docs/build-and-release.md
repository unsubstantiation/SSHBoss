# Building and releasing

[The readme](../readme.md#build) has the build commands; Android is in
[its own page](android.md#building).

## Debian and portable Linux

**SSHBoss is experimental and not ready for production transfers.** See
[transfers](transfers.md).

Download `sshboss-debian-YY-MM-DD-HH.zip`, extract it to a writable folder you
trust, and run `sshboss/sshboss-gui` (keep `sshboss-gui.bin` beside it). The
vault `sshboss.dat` is created in the same folder; no root access is needed.
It needs glibc 2.36 or later (Debian 12+) and:

```sh
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 libasound2
```

If nothing appears: run `./sshboss-gui` in a terminal to see the error,
`chmod u+x sshboss-gui sshboss-gui.bin` if extraction removed the permission,
and `ldd ./sshboss-gui.bin` to find missing libraries. Do not run it as root or
replace an existing vault with an empty file.

Each start refreshes a per-user menu entry unless a system-wide entry exists.
`cargo xtask install-linux` installs a build under `~/.local`. The `.deb`
package is attached to GitHub releases (below). Installed in `/usr/bin` it
cannot write beside the executable, so a first run there keeps its vault in
a `vault` subdirectory of the configuration directory instead — unless a
vault already exists beside the executable, which always wins.

## Windows links

`sshboss-gui.exe --install-url-handlers` offers SSHBoss for the `sftp`, `ssh`,
`scp`, `ftp`, `ftps`, `ftpes`, `dav`, `davs`, `webdav`, `webdavs` and `s3`
schemes, for the current user. Choose the defaults in Windows Settings; you
review a link before it connects. `--uninstall-url-handlers` removes it (a
default you chose may need changing in Settings).

Install again after moving the executable. Registration is refused if another
application owns the entry, or if the path contains `%` or a quotation mark.

## Versions

The version is the build date in Alaska Standard Time (UTC−9, fixed all year).

| Where | Form | Example |
| --- | --- | --- |
| Help dialog and download names | `YY-MM-DD-HH` | `26-11-16-11` |
| Cargo, Tauri and npm | `YYYY.M.D` | `2026.11.15` |
| Debian package | `YYYY.M.D.HHMM` | `2026.11.15.1950` |

CI uses the commit's time through `SOURCE_DATE_EPOCH`; two builds in the same
hour have the same name. For a release, set the date in `Cargo.toml`,
`tauri.conf.json`, `ui/package.json`, `ui/package-lock.json` and a new
`debian/changelog` entry, then run `cargo xtask check-build-version`.

```sh
date -u -d '-9 hours' '+%Y.%-m.%-d'
```

## Dependencies

`Cargo.lock` is committed and CI builds with `--locked`. To change a dependency,
regenerate the lockfile with Cargo and review the difference. The
`cargo-resolution` artifact records what a CI build used;
`cargo xtask review-cargo-resolutions` compares two of them. Builds are not
claimed to be reproducible bit for bit.

## CI

| When | What runs |
| --- | --- |
| Pull request | Rust and interface tests on Linux, engine and platform tests on Windows, compile checks for the Windows and Android applications, an experimental (non-blocking) compile check of the core crates on macOS, dependency audit |
| Push to `master` | Linux and Windows builds with window tests, the signed Android APK, and the KDrive, xrdp and backup-portability tests |
| Tag push, or started by hand | **Release** publishing (below); the manual Android emulator smoke ([Android](android.md)) |

The downloads are artifacts of the `master` runs. Tagging a commit
(`v*`) — or starting **Release** by hand with an existing tag — runs
`.github/workflows/release.yml`, which attaches that commit's master-run
artifacts (portable bundles, the binary package and, when the run was
signed, the APK) to a GitHub release. The tag must point at a commit whose
master builds are green. The workflows in `.github/workflows/` are the
reference.

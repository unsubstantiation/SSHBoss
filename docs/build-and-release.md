# Building and releasing

Build commands are in [the readme](../readme.md#build) and [Android](android.md#building).

## Debian and portable Linux

**Experimental; not ready for production transfers** (see [transfers](transfers.md)).

Download `sshboss-debian-YY-MM-DD-HH.zip`, extract it to a writable folder you trust, and
run `sshboss/sshboss-gui` (keep `sshboss-gui.bin` beside it). The vault `sshboss.dat` is
created in the same folder, and no root access is needed. It needs glibc 2.36 or later
(Debian 12+) and:

```sh
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 libasound2
```

If nothing appears, run `./sshboss-gui` in a terminal to see the error. Run
`chmod u+x sshboss-gui sshboss-gui.bin` if extraction removed the permission, and
`ldd ./sshboss-gui.bin` to find missing libraries. Do not run it as root, and do not
replace an existing vault with an empty file.

Each start refreshes a per-user menu entry unless a system-wide one exists.
`cargo xtask install-linux` installs a build under `~/.local`. The `.deb` is attached to
GitHub releases. Installed in `/usr/bin`, the program cannot write beside its executable,
so its first run keeps the vault in a `vault` subdirectory of the configuration directory.
A vault that already exists beside the executable always wins.

## Windows links

`sshboss-gui.exe --install-url-handlers` offers SSHBoss for the `sftp`, `ssh`, `scp`,
`ftp`, `ftps`, `ftpes`, `dav`, `davs`, `webdav`, `webdavs` and `s3` schemes, for the
current user. Choose the defaults in Windows Settings. You review each link before it
connects. `--uninstall-url-handlers` removes the registration. A default you chose may
need changing in Settings.

Install again after moving the executable. Registration is refused if another application
owns the entry, or if the path contains `%` or a quotation mark.

## Versions

The version is the build date in Alaska Standard Time (UTC−9, fixed all year).

| Where | Form | Example |
| --- | --- | --- |
| Help dialog and download names | `YY-MM-DD-HH` | `26-11-16-11` |
| Cargo, Tauri and npm | `YYYY.M.D` | `2026.11.15` |
| Debian package | `YYYY.M.D.HHMM` | `2026.11.15.1950` |

CI uses the commit's time through `SOURCE_DATE_EPOCH`, so two builds in the same hour
have the same name. For a release, set the date in `Cargo.toml`, `tauri.conf.json`,
`ui/package.json`, `ui/package-lock.json` and a new `debian/changelog` entry. Then run
`cargo xtask check-build-version`.

```sh
date -u -d '-9 hours' '+%Y.%-m.%-d'
```

## Dependencies

`Cargo.lock` is committed, and CI builds with `--locked`. To change a dependency,
regenerate the lockfile with Cargo and review the diff. The `cargo-resolution` artifact
records what a CI build used. `cargo xtask review-cargo-resolutions` compares two of them.
Builds are not claimed to be reproducible bit for bit.

## CI

| When | What runs |
| --- | --- |
| Pull request | Rust and interface tests on Linux, engine and platform tests on Windows, compile checks for the Windows and Android applications, an experimental (non-blocking) compile check of the core crates on macOS, dependency audit |
| Push to `master` | Linux and Windows builds with window tests, the signed Android APK, and the KDrive, xrdp and backup-portability tests |
| Tag push, or started by hand | **Release** publishing (below); the manual Android emulator smoke ([Android](android.md)) |

Downloads are artifacts of `master` runs. Tagging a commit (`v*`), or starting **Release**
by hand with an existing tag, runs `.github/workflows/release.yml`. It attaches that
commit's `master` artifacts (portable bundles, the binary package and, when the run was
signed, the APK) to a GitHub release. The tag must point at a commit whose `master` builds
are green.

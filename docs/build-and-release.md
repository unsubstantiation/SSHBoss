# Building and releasing

[The readme](../readme.md#build) has the build commands. Android is in
[its own page](android.md#building).

## Debian and portable Linux

**SSHBoss is experimental and not ready for production transfers.** See
[transfers](transfers.md).

Download `sshboss-debian-YY-MM-DD-HH.zip`, extract it to a writable folder you
trust, and run `sshboss/sshboss-gui`. Keep `sshboss-gui.bin` beside it. The vault
`sshboss.dat` is created in the same folder. No root access is needed.

It needs glibc 2.36 or later (Debian 12 or later) and these libraries:

```sh
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 libasound2
```

If nothing appears when you open it:

- run `./sshboss-gui` in a terminal to see the error;
- run `chmod u+x sshboss-gui sshboss-gui.bin` if extraction removed the
  permission;
- run `ldd ./sshboss-gui.bin` to find missing libraries.

Do not run it as root or replace an existing vault with an empty file.

Each start updates a menu entry for your user, unless a system-wide entry exists.

`cargo xtask install-linux` installs a build under `~/.local`. The `.deb` package
exists **only for testing** and is not published: installed in `/usr/bin`, it
cannot create its vault as an ordinary user.

## Windows links

`sshboss-gui.exe --install-url-handlers` offers SSHBoss as an application for
`sftp`, `ssh`, `scp`, `ftp`, `ftps`, `ftpes`, `dav`, `davs`, `webdav`, `webdavs`
and `s3` links, for the current user. Choose the defaults in Windows Settings. You
review a link before it connects.

`--uninstall-url-handlers` removes it; a default you chose may need changing in
Settings. After moving the executable, install again. Registration is refused if
another application owns the entry, or if the path contains `%` or a quotation
mark.

## Versions

The version is the build date in Alaska Standard Time (UTC−9, all year).

| Where | Form | Example |
| --- | --- | --- |
| Help dialog and download names | `YY-MM-DD-HH` | `26-11-16-11` |
| Cargo, Tauri and npm | `YYYY.M.D` | `2026.11.15` |
| Debian package | `YYYY.M.D.HHMM` | `2026.11.15.1950` |

CI uses the commit's time, through `SOURCE_DATE_EPOCH`. Two builds in the same
hour have the same name.

For a release, set the date in `Cargo.toml`, `tauri.conf.json`,
`ui/package.json`, `ui/package-lock.json` and a new `debian/changelog` entry.
Then run `cargo xtask check-build-version`.

```sh
date -u -d '-9 hours' '+%Y.%-m.%-d'
```

## Dependencies

`Cargo.lock` is committed and CI builds with `--locked`. To change a dependency,
regenerate the lockfile with Cargo and review the difference. The
`cargo-resolution` artifact records what a CI build used;
`cargo xtask review-cargo-resolutions` compares two of them.

Builds are not claimed to be reproducible bit for bit.

## CI

| When | What runs |
| --- | --- |
| Pull request | Rust and interface tests on Linux, engine and platform tests on Windows, compile checks for the Windows and Android applications, dependency audit |
| Push to `master` | Linux and Windows builds with window tests, the signed Android APK, and the KDrive, xrdp and backup-portability tests |

The downloads are artifacts of the `master` runs. No workflow creates a GitHub
release. The workflows in `.github/workflows/` are the reference.

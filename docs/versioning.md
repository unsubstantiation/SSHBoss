# Versioning

SSHBoss's version is the **date of the build**. The arbitrary `0.1.0` (crate,
frontend) and `1.0-7` (Debian package) numbers are gone.

## What a user sees

The version shown in the app - the line in the Help dialog - is
`YY-MM-DD-HH`, for example `26-11-16-11`: the build's Alaska
Standard Time (UTC-9, fixed; AKST does not observe daylight saving), at hour
precision. It is stamped into the frontend by
`cargo xtask ui-build` (`window.SSHBossBuildVersion`), which is bundled into
every host of the page: the desktop window and the Android app.

`SOURCE_DATE_EPOCH`, when set, pins the instant for reproducible builds;
otherwise the clock at build time is used. CI sets it to the commit timestamp,
so CI stamps represent that instant rather than the actual build time.

## What a package carries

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

## Bumping for a release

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

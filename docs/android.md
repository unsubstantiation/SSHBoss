# Android

The Android application uses the same Rust service and interface as the desktop,
inside the system WebView. It needs Android 10 (API 29) and Android System
WebView 139 or newer, which is the first Chromium release that drops Android 8
and 9. Older releases get no further WebView security updates, and this
application stores SSH credentials, so those devices are not supported. If a
device has an older WebView, update it from the Play Store first.

CI builds the application and verifies the signed APK. The **Android
emulator smoke** workflow (started by hand from the Actions tab) additionally
builds the debug APK, boots an emulator and runs the emulator harness
against it. No physical device is tested.

## Files

- You choose folders through Android's file picker. Access lasts across restarts
  until you revoke it.
- Writing to these folders has extra risks and limits: see
  [transfers](transfers.md#android-granted-folders).
- Android can stop background work, so a transfer may not finish while the
  application is in the background.

## Biometric unlock

**Enable biometric unlock on this device** lets a fingerprint or face replace
typing the vault password. It is off by default, needs Android 9 or later, and
Android 11 or later requires a strong biometric.

- The password is sealed by the Android Keystore on that device and never reaches
  the page. It is not part of a backup.
- If the prompt is cancelled or locked out, or your enrolled biometrics change,
  use the password.

This Keystore guarantee is Android-only. Linux uses an owner-readable wrapping
key behind an fprintd prompt, and Windows uses Windows Hello behind user-scope
DPAPI; neither desktop mechanism is hardware-bound key release. See
[Security](security.md#biometric-unlock-is-an-application-gate) and
[vault recovery](vault-and-backup.md#biometric-unlock-and-recovery).

## Links and sharing

SSHBoss offers to open `sftp`, `ssh`, `scp`, `ftp`, `ftps`, `ftpes`, `dav`,
`davs`, `webdav`, `webdavs` and `s3` links; you review the connection first.

Files shared to SSHBoss are staged until you confirm the upload: at most 100
items and 512 MiB, and if one fails the whole selection is refused. Android can
remove staged files, or a provider can withdraw them, before you confirm; after
a crash, check whether the share arrived.

## Building

You need the [desktop build tools](../readme.md#build), Java 25, the Android NDK
and Android SDK platform 36 with build tools 36.0.0. Set `ANDROID_HOME` and
`NDK_HOME`, then run from the repository root:

```sh
rustup target add aarch64-linux-android
npm --prefix ui ci
npm --prefix ui run build
cargo xtask tauri android init --ci --skip-targets-install
cargo xtask prepare-android-project
cargo xtask android-release-signing
cargo xtask tauri android build --ci --apk --target aarch64 --features native-shell
cargo xtask verify-android-apk --build-type release
```

The application ID is `com.fairuniversal.sshboss`
(`crates/sshboss-tauri/tauri.conf.json`).

## Signing

`android-release-signing` puts the release keystore into the generated project,
which Git ignores. It reads:

| Variable | Meaning |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Required. The `.jks` or `.keystore` file in base64 |
| `ANDROID_KEYSTORE_PASSWORD` | Required |
| `ANDROID_KEY_ALIAS` | Needed only if the keystore has more than one key |
| `ANDROID_KEY_PASSWORD` | Defaults to the keystore password |

In GitHub Actions these are secrets of the `android-release` environment. Create
the keystore once, outside the repository:

```sh
keytool -genkeypair -v -keystore sshboss-release.jks -alias sshboss \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=SSHBoss, O=Fair Universal"
base64 -w0 sshboss-release.jks
```

**Back up the keystore and its password.** Without them, no later version can
update an existing installation.

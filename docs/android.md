# Android

The Android app uses the same Rust service and interface as the desktop, inside the
system WebView. It needs Android 10 (API 29) and Android System WebView 139 or newer.
Chromium 139 is the first release that drops Android 8 and 9. Older WebViews get no
further security updates, and this app stores SSH credentials, so those devices are
not supported. Update the WebView from the Play Store first.

CI builds the app and verifies the signed APK. The manual **Android emulator smoke**
workflow also boots an emulator and runs the emulator harness. No physical device is tested.

## Files

- Folders are chosen with Android's file picker. Access lasts until you revoke it.
- Writes to these folders have extra limits: see
  [transfers](transfers.md#android-granted-folders).
- Android can stop background work, so a transfer may not finish while the app is in the background.

## Biometric unlock

**Enable biometric unlock on this device** lets a fingerprint or face replace the
vault password. It is off by default. Android 11 or later requires a strong biometric.
The password is sealed by the Android Keystore on this device, never reaches the page,
and is not part of a backup. If the prompt is cancelled or locked out, or your enrolled
biometrics change, use the password.

The Keystore guarantee is Android-only. See [Security](security.md#biometric-unlock-is-an-application-gate)
and [vault recovery](vault-and-backup.md#biometric-unlock-and-recovery).

## Links and sharing

SSHBoss offers to open `sftp`, `ssh`, `scp`, `ftp`, `ftps`, `ftpes`, `dav`, `davs`,
`webdav`, `webdavs`, `s3` and `telnet` links, after you review the connection.

Shared files are staged until you confirm the upload: at most 100 items and 512 MiB.
If one item fails, the whole selection is refused. Android or the provider can withdraw
staged files before you confirm. After a crash, check whether the share arrived.

## Building

You need the [desktop build tools](../readme.md#build), Java 25, the Android NDK, and
Android SDK platform 36 with build tools 36.0.0. Set `ANDROID_HOME` and `NDK_HOME`, then
run from the repository root:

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

The application ID is `com.fairuniversal.sshboss` (`crates/sshboss-tauri/tauri.conf.json`).

## Signing

`android-release-signing` copies the release keystore into the generated project, which
Git ignores. It reads:

| Variable | Meaning |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Required. The `.jks` or `.keystore` file in base64 |
| `ANDROID_KEYSTORE_PASSWORD` | Required |
| `ANDROID_KEY_ALIAS` | Needed only if the keystore has more than one key |
| `ANDROID_KEY_PASSWORD` | Defaults to the keystore password |

In GitHub Actions these are secrets of the `android-release` environment. Create the
keystore once, outside the repository:

```sh
keytool -genkeypair -v -keystore sshboss-release.jks -alias sshboss \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=SSHBoss, O=Fair Universal"
base64 -w0 sshboss-release.jks
```

**Back up the keystore and its password.** Without them, no later version can update an
existing installation.

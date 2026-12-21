# Native and Android integration boundaries

## Desktop drops and URI activation

Tauri's event listener uses a numeric callback registered with
`transformCallback`. The host includes the drop's physical position; the page
converts it to CSS pixels for pane hit-testing, with the focused pane as a
fallback. The path list is authoritative when supplied, so its first path is
not added again from the legacy `source_path` field. Top-level dropped names
with leading or trailing whitespace are refused rather than silently renamed by
transfer name normalization. Other unsupported paths and symbolic links are
also refused. A failed multi-item upload staging attempt removes its whole
private batch, including a partially written current file. Native filesystem
sources for remote drops stream in 64 KiB chunks under the configured bounds.
Local-pane file copies and SAF URI drop sources can still read a whole file into
memory; the streaming statement does not apply to those paths.

The jsdom test models Tauri's callback-ID contract and pane coordinates; the
Rust service tests exercise path drops and conflicts. Neither proves a real
operating-system drag into WebKit/GTK or WebView2. Existing GIO tests select an
isolated XDG default and launch a custom-prefix desktop entry, and existing
Linux/Windows launcher tests cover URL delivery and review, but these do not
establish real user desktop defaults or hostile URL handling on all platforms.

## Android deep links

The generated manifest registers one `ACTION_VIEW` intent filter (DEFAULT plus
BROWSABLE) for exactly the session schemes `url_registration::SCHEMES`
accepts - `sftp`, `ssh`, `scp`, `ftp`, `ftps`, `ftpes`, `dav`, `davs`,
`webdav`, `webdavs`, `s3` - and never `http` or `https`, so a link tapped in
another app can reach the review the desktop performs for a launcher URL. The
Kotlin OS shim queues the intent on `load` and `onNewIntent` and triggers
`sshboss_drain_android_intents`, where Rust (`sshboss_platform::android::host`)
persists the URI into an owner-only (`0600`) atomic state file in
`Activity.dataDir` beside the incoming share record (bounded length, no control
characters, duplicates collapsed); the android-gated `sshboss_take_launch_url`
command hands the page the first URL the review accepts, acknowledges that one
and every URL that can never be reviewed, and leaves a second well-formed URL
staged for the next take. The page opens the same review-before-connect dialog
it opens on the desktop and never connects by itself. Host tests cover the
manifest text (`android-manifest`), Rust state handling (`gui-cli`) and page
integration (`gui`). On-device resolver selection and delivery to cold or
running apps still need runtime testing.

## Android shares

Incoming content URIs are staged by Rust (`IncomingIntentStore` in
`sshboss_platform::android::host`) into app-private cache using chunked reads
through the thin Kotlin `ContentResolver` shim, with a 100-item and a 512 MiB
batch limit. Failure anywhere in staging removes batches already created in that
attempt; unsupported URI schemes fail rather than being silently skipped. A
successfully staged SEND intent records pending paths in an owner-only (`0600`)
atomic state file in `Activity.dataDir` (outside `config/`). The Rust bridge
peeks and publishes one deterministic manifest per file before acknowledging it,
retries failures and reports them to the page, and serializes concurrent polls.
Pending batches are excluded from age-based cleanup. Manifest claims use a
same-directory rename so concurrent consumers cannot both claim the same
manifest on Windows or Linux.

This is not a transactional or exactly-once delivery guarantee: a process death
between staging bytes and saving the durable record can orphan a cache batch; a
crash during manifest claim/queueing can leave a claim or lose an unqueued
item. An acknowledgement failure combined with another consumer removing the
manifest can permit a duplicate on retry. Cache eviction, clearing app data,
provider revocation and device storage failures remain external limitations.
The explicit `sshboss_handle_share_intent` command reports manifest failure but
may leave its staged cache files for age-based cleanup; its caller must retry
with the source URIs. Automatic share uploads use `/api/shell/consume`, not the
native-drop conflict dialog: per-item queue refusals are reported, and a
consumed refusal is not automatically retried.

A previous Android emulator suite covered the external-storage
DocumentsProvider and a DocumentsUI grant. It did not cover third-party
providers, real share-sheet selection, SEND_MULTIPLE, upload conflicts, or
physical devices. Current Android CI builds and verifies the signed APK but does
not run that emulator suite or other Android runtime tests.

## Evidence

- [Android and desktop integration run](https://github.com/unsubstantiation/SSHBoss/actions/runs/46112542095): unsigned APK build, external-storage provider and explicit SEND emulator scenarios; Linux and Windows native-shell builds and targeted claim/drop tests. The SEND is explicitly addressed to the app, not selected by the Android share sheet.
- The local UI suite exercises the callback-ID and scaled hit-test stubs. Local GIO tests launch an isolated-default custom-prefix entry into a stub executable. These are not physical desktop drag or default-selection tests.
- [Final desktop drop regression run](https://github.com/unsubstantiation/SSHBoss/actions/runs/46113595393): Linux and Windows bounded staging, native path handling and concurrent manifest claim tests, including a single native upload and over-limit refusal.

- [Final Android review](https://github.com/unsubstantiation/SSHBoss/actions/runs/46124619130): unsigned debug APKs for both ABIs and the API 35 x86_64 emulator smoke passed on the later code. The scope remains the specific emulator scenarios above, not physical devices, arbitrary providers or share-sheet selection.

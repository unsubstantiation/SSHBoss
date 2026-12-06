# Incomplete-feature audit — `80f5367`

> **Superseded on 2026-12-06 by [the audit at 8d1cbc6](incomplete-feature-audit-8d1cbc6.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `80f53678d6166e0a86667753b9c267942c6e5b34` (master, the merge of PR #207,
which executed every chunk of [the f4bf01d audit](incomplete-feature-audit-f4bf01d.md)).
Branch `arena/e536ea6b-sshboss`, pull request #208. This is a source-level audit of
what is incomplete *at this baseline*, a prioritized list of workable chunks, and
the record of executing them. Rows the earlier audits closed stay closed unless
the evidence shows they are not: one is, and it is F1.

Method: read the tree and the ledger, not the older documents' claims about them;
run every repository gate that runs without a Rust toolchain; read what master's
own workflows reported for the merge commit *and* for the last commit whose build
workflows loaded, step by step through the jobs API (the logs themselves sit on a
host this workspace cannot reach); and use the `pull-request-checks` workflow as
the only available Rust compiler. No physical device, emulator, third-party
server, real desktop session or independent reviewer exists in this workspace,
and nothing below claims their evidence.

## 1. What master said about the merge (read first)

The merge commit's three build workflows — Debian, Android and Windows — **did not
load**: runs 47612910819, 47612910007 and 47612909178 (2026-12-06T05:24Z) employ
no job and say only "This run likely failed because of a workflow file issue". The
two workflows the previous audit did not touch ran green on the same commit (X2Go
KDrive 47612911749, Cross-OS backup portability 47612911816). The previous
audit's E1 recorded the same three workflows as repaired; that was wrong. The
diff between the last commit whose builds loaded (`287704f`) and `80f5367` is
the E1 guard block and its comment, and the comment spelled the workflow
expression delimiter out in order to say it must not be used. GitHub reads an
expression wherever it appears in the file, a shell comment inside a `run:` block
included, and an empty one is a syntax error to the loader: `actionlint` reads
that line as "unexpected end of input while parsing variable access … expecting
IDENT" (`debian-build.yml:228`, and the same line in the other two files). The
hygiene gate could not see it by construction — its head rule needs a name after
the delimiter and its brace-word rule excludes the delimiter — and the case that
executed the guard stripped comment lines before looking for one. This is F1.

Two consequences follow, and they frame everything below. No product build has
been produced from master since `f4bf01d`: nothing from PR #206 or #207 has been
packaged for Debian, built for Windows, or compiled for Android — the C8 Kotlin
has never met a compiler, and the android-gated Rust had not either until this
branch's pull request lane compiled it (F2). And the last commit whose builds
did load, `287704f` (runs 47552612139 Windows, 47552612091 Android, 47552612082
Debian, all green), is master's most recent real evidence: read step by step, it
answers eight ledger rows that still described earlier failures as current (F3).

## 2. The chunk list, by priority

Each chunk is sized to be finishable with the evidence this workspace can
produce, or states exactly which outside validation it defers. "Verified" means
what ran here (Python/Node gates, `pull-request-checks` runs) unless a master run
is named.

### F1 (P0) — The three build workflows load again, and two gates read what the loader reads

- **Done when:** the four comments name the delimiter in words; the hygiene gate
  refuses an empty, unterminated or ill-written expression wherever it sits in
  the file, and a shell comment that spells one out under any shell; a second,
  independent reader of the loader's own grammar runs in the pull request lane
  before the toolchain is installed; both are red on master's files at the four
  lines and green on the repair.
- **Verified:** red on the `80f5367` files (eight findings at exactly the four
  comment sites), green on the tree; actionlint over all six workflow files
  shows no expression finding on the repaired files and the same stale
  `ubuntu-24.04` label notes as the `287704f` files that loaded. The pull
  request job ran the new lane green in runs 47614201212, 47614687986 and
  47615304419. **Not provable here:** that GitHub loads the three files — the
  master runs on the merge commit are that evidence, and the first product build
  since `f4bf01d`.

### F2 (P0) — The surface no compiler had read: the C8 Kotlin and the android-gated Rust

- **Done when:** the Kotlin and the two Android-only Rust additions from PR #206
  are read against the pinned plugin API rather than assumed; every asymmetry
  with the siblings they mirror is removed or pinned; the pull request lane
  compiles the android-gated Rust for the Android target on every pull request.
- **Verified:** read against `tauri-v2.13.0`'s own Android sources (`Invoke.kt`,
  `annotation/InvokeArg.kt`): `parseArgs` is a plain Jackson read and the
  annotation a runtime marker, `onNewIntent` predates C8, and the additions
  mirror the share commands member for member; the one asymmetry was the link
  arguments without `@InvokeArg`, restored and pinned for every argument class.
  The new `android-target` job's first run (47614687986) checked every
  dependency crate and `sshboss-engine`, `sshboss-platform` and
  `sshboss-service` for `aarch64-linux-android` and stopped at
  `tauri::generate_context!`, because nothing had built `ui/dist`; with the UI
  built first, as the Android job builds it, the second run (47615304419)
  passed the check in 1 min 19 s — the first compiler reading of the C8 Rust.
  **Not provable here:** the Kotlin, whose only compiler stays master's
  Android job (F5 records why the pull request lane does not build it).

### F3 (P1) — The ledger says what master's last green builds showed

- **Done when:** every row whose gap text describes a failure or an absence
  that run `47552612139`, `47552612091` or `47552612082` answered names that
  run, keeps its history, and ends with what remains; the triage rows carry the
  same; the generated plan and inventory follow.
- **Verified:** nine rows (`automation.dotnet`, `automation.powershell`,
  `automation.command-interpreter`, `automation.literal-gui-command`,
  `gui.local-symlink`, `backup.full-export-import`,
  `platform.android-saf-local-copy-move`, `platform.android-saf-session-transfers`,
  `security.gssapi-and-tunnels`) and the nine triage rows that carried the same sentences; the harness scripts that
  make a green step mean what the rows now say were read (`windows_automation_smoke.ps1`
  throws on every failure path; the Android smoke drives both interrupted
  restores unconditionally and was green with the SAF scenarios present at
  `287704f`, checked through the contents API). The inventory case that pins the
  backup row's run citation names both runs. Parity checker and `test_parity_inventory` (38 then, 39 at the final commit)
  green. No status changes: each row stays partial for the reasons that remain.

### F4 (P2) — `sessions.site-manager`: the two behaviours the smoke did not drive

- **Done when:** the packaged smoke drives the list's filter and sort through
  the page's own `renderSites()` and an OpenSSH-config site import (scan, a
  commit refused against another scan's fingerprint, the commit, the page's
  listing) in `verifyAndroidSiteManager`; the key/session export read back
  after deletion (another password refused, the import refused with 409 while
  a remote tab is connected) in `verifyAndroidKeySessionRoundTrip`, a phase
  of the backup path in a restarted process; the row, the triage and the plan
  say so and name the first runs.
- **Verified here:** the generated `initial` expression compiles under the
  existing template case; every field the phase asserts was read from the
  service (`last_used` is epoch seconds, `imported` holds names, the stale
  fingerprint is 409, another password is 400); an inventory case pins what
  both phases drive. **The emulator's first verdict** (master run 47619120453
  at `8d1cbc6`, after the merge): the filter, the sort and the OpenSSH import
  ran, and the key/session import inside the `initial` phase was refused with
  409 — "Disconnect remote sessions, close terminals, and wait for connection
  attempts to finish before restoring" — because the import is a
  restore-class route (`ensure_full_restore_quiescent`) and `initial` keeps a
  remote tab connected from earlier scenarios. The round trip therefore moved
  to the backup path, where the restarted process has the vault locked and no
  tab; the new phase pins the 409 as a refusal before it completes the round
  trip (pull request #209). **Not provable here:** the moved phase's own run
  — it is the next master Android job's, and a failure names the phase in its
  annotation.

### F5 (P3) — Decisions recorded, no code

- **The Kotlin's compiler stays master's Android job.** Compiling it on a pull
  request needs the generated Tauri Android project and Gradle against the
  runner's SDK, which is the Android job's whole first half; the pull request
  lane now compiles the Rust half in two minutes (F2) and the Kotlin is read
  against the pinned plugin sources instead. A Kotlin compile on every pull
  request is a lane of its own and a maintainer's decision, not this audit's.
- **Carried from the previous audit's E4, unchanged:** X11/Waypipe viewers over
  a jump host (design work with real X servers as evidence); a session-backed
  automation route on the Windows runner (no protocol server fixture there);
  packaged smoke beyond F4 on a physical device; GSSAPI KEX, Android GSSAPI,
  delegation review (a KDC and an independent reviewer); and E2's residual
  window, a server that replaces an empty directory regardless between LSTAT
  and RENAME, which no SFTP v3 primitive can close.

## 3. What no chunk here can schedule

Unchanged: physical Android devices and Keystore variants; an emulator (master's
Android job alone has one); third-party DocumentsProviders; production or
third-party protocol servers; real desktops, file managers and compositors;
Windows symlink privilege refusal and console control; a KDC or Active
Directory; an independent delegation reviewer; the workflow loader itself for
the three build files, which reads them only on a push to master; and any
workflow log, which is served from a host outside this workspace's reach - step
conclusions and annotations are the ceiling.

## 4. Execution record

Each entry says what ran and what did not. "Ran" means in this workspace
(Python/Node gates) unless a workflow run is named.

### F1 — the workflows load again; two readers guard the class (done here)

The four comments (debian ×1, android ×2, windows ×1) name the delimiter in
words and cite the runs. `check_repo_hygiene.py` gained `expression_problems`:
every opening delimiter in the raw text is read to its close over single-quoted
strings and refused when empty, unterminated or written with a character the
syntax has no use for, wherever it sits; a shell comment in a `run:` block that
spells one out is a finding under every shell. `test_build_version.py` reads
the whole guard, comments included. `tools/check_workflow_load.js` runs the
`actionlint` npm package (the Go tool as WebAssembly, pinned by integrity in
`tools/workflow-lint/`) over every workflow in a new first step of the pull
request job; every finding fails the lane except the tool's stale
`runner-label` table, which reports `ubuntu-24.04` unknown on files that load.
Cases: the master-breaking comment is red at line 14 of the synthetic step with
both findings, the wording that names the delimiter is green, a YAML comment
outside any job is read the same way, the loader reads to the first `}}` across
lines, an unterminated delimiter is reported once and ends the scan, `;` is
refused and `fromJson(...)` with a string holding `}}` is not; a comment with a
well-formed expression is reported under `bash` and `pwsh`, code passing a
value is not; the lane's script is executed against the tree (green) and against
a root holding the empty-expression file (red, naming the spot); the step is
pinned to run before the toolchain. `test_repo_hygiene` (29), `test_build_version`
(8), `test_workflow_triggers` (18) and the actionlint run are green here.

### F2 — the Kotlin read against its API; the android-gated Rust compiled on a pull request (done; Kotlin deferred to master)

`LinkUrisArgs` carries `@InvokeArg`; a case pins it for all fifteen argument
classes, the two link commands beside the share ones, `ACTION_VIEW` staging,
and the three Rust halves (`staged_link_uris` in the trait default, the desktop
stub and the plugin bridge, the `UriList` and the two plugin calls). The
`android-target` job: `dtolnay/rust-toolchain@stable` with
`targets: aarch64-linux-android`, `CC`/`AR` pointed at the runner's own NDK
clang for `ring`, `cargo check --locked --target aarch64-linux-android -p
sshboss-tauri --features native-shell` through `run_cargo_ci.py`, after
`npm --prefix ui test` builds `ui/dist` for `generate_context!`. The first
run's error was read from its annotation, not its log. The trigger case pins
the target, the command, the cross compiler, the annotation wrapper, the
absence of a link step, the UI before the check, and the `native-shell` gate the
plugin bridge sits under.

### F3 — nine rows and nine triage rows name the runs that answered them (done)

Each gap keeps its history and ends with what remains; each met acceptance
names its run. The run citations were checked against the harness sources at
the cited commit where the claim depends on them (`full-interruption-import`
and the SAF phases present at `287704f`; the automation harness's failure
paths). Regenerated plan and inventory; `check_upstream_parity.py` and
`test_parity_inventory` (39) green.

### F4 — filter, sort and the OpenSSH import ran on the emulator; the key/session round trip was refused there and is now its own backup-path phase (first verdict in; moved phase runs next)

`23e18cc` put all three behaviours into `verifyAndroidSiteManager`. Merged as
`8d1cbc6`; master's Android job (run 47619120453) built the signed APK — the
Kotlin compiled, 6 min — and reached the smoke: the filter, the sort and the
OpenSSH import passed, and the key/session import was refused with 409 inside
the `initial` phase. That is the service's restore guard doing its job: the
import requires no connected remote tab, terminal or pending connection, and
by then the phase has one. Fixed forward in pull request #209: the round trip
is now `verifyAndroidKeySessionRoundTrip`, run by `restart_and_run
backup-roundtrip` on the backup path, where the app is quiescent; it asserts
the 409 with a tab open, then closes the tab and completes the export →
delete → import → fields round trip. The site manager phase keeps the filter,
the sort and the OpenSSH import and deletes the two imported sites at its
end. Ledger row, triage row, plan and inventory name both phases and the run;
the inventory case pins the split (no `/api/vault/` route left in the
`initial` phase).

### F5 — decisions recorded, no code (done)

As §2 says.

### Final state

All local gates green at the final code commit: `check_upstream_parity.py` (with
the regenerated plan and inventory), `check_repo_hygiene.py`, the actionlint
lane, `check_ci_test_execution.py`, `check_shared_frontend.py`,
`compile_translations.py --check`, `check_platform_conversion.py`,
`check_wayland_compatibility.py`, and the tools suite (433 cases, 12 skipped
for want of a device, emulator, dotnet or pwsh). The pull request runs:
47614201212 (`bf2b786`, cancelled by the next push after the actionlint step
passed), 47614687986 (`6678c49`: workspace green, Android-target red for the
missing `ui/dist`), 47615304419 (`3fc9c3a`: both jobs green), 47616871872
(`aba2d52`, this document's commit: both jobs green). Pull request #208 was
merged as `8d1cbc6`.

**Master at `8d1cbc6` — F1 proven, the first product builds since `f4bf01d`:**
the three build workflows loaded and ran with jobs. Debian 47619120452 green
(both jobs: the Linux checks and the `.deb`), Windows 47619120481 green (MSVC),
Android 47619120453 red at its smoke step only — the signed APK was built
("Build signed release APK", 06:55–07:01Z: the C8 Kotlin compiled), verified,
uploaded, and the user-image job is green. The smoke stopped on F4: the
filter, the sort and the OpenSSH import passed and the key/session import
inside the `initial` phase was refused with 409 by the restore guard, because
a remote tab was connected (§4, F4). X2Go 47619120431 and cross-OS backup
47619120405 are green. The moved `backup-roundtrip` phase's first run is the
next master Android job's; the next audit records it.

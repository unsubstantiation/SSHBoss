# Incomplete-feature audit — 2026-12-06

Baseline: `287704f489d0043eace77f4ac8e90a14d0b54e42` (master, the merge of
PR #205), branch `arena/187e2332-sshboss`. This is a source-level audit of
what is incomplete *at this baseline*, a prioritized list of workable chunks,
and the record of executing them. It supersedes the open-row readings in
[incomplete-feature-review-2026-12-02.md](incomplete-feature-review-2026-12-02.md)
where that file is stale; the older inventories remain historical records.

Method: read the current tree, not the older documents' claims about it; run
every repository gate that runs without a Rust toolchain; and use GitHub
Actions (the `pull-request-checks.yml` workflow and one temporary dispatch
workflow, retired before merge) as the only available Rust compiler. No
physical device, third-party server, real desktop session or independent
reviewer exists in this workspace, and nothing below claims their evidence.

## 1. Closed by reading this baseline (no work; do not reopen)

| Old row | Current source evidence |
| --- | --- |
| R1 S3 mkdir marker race | `crates/sshboss-proto/src/s3.rs:2101-2126` signs `If-None-Match: *`, maps 409/412 to a conflict, has no unconditional fallback; contract in [s3-folder-creation.md](s3-folder-creation.md); three `s3_mkdir_*` cases in `tests/webdav_and_s3.rs`. |
| R2 selective-import key/metadata journaling | `backup.rs:706-741` exposes `reserve_selective_merge_material`; `restore_journal.rs:185-235` implements reservation with rollback, and the `selective_material_*` / `selective_merge_recovery_matrix_*` cases cover partial publication, unsafe targets, process death and idempotent retry. |
| R7 S3 session-token persistence | `lib.rs:6835-6856` keeps/clears/validates `s3_session_token`, never returns it to the page (`tabs.rs:243-244`), and interchange export refuses a saved token by name (`lib.rs:13066-13067`); cases at `lib.rs:17820-17880`. |
| D5 multi-source conflict list | The hazard is closed and the decision recorded: `check_local_conflicts_and_overlap` has a production caller at decision time for its self-copy / directory-into-itself refusals (`queue.rs:3411-3414`); its many-sources-into-one-directory list still has no single-job production shape — `handle_transfer_drop` (`lib.rs:10241`) queues each dropped name as its own item and `QueueJob::LocalCopyOrMove` is single-source — so the list stays unwired on purpose (this audit's C5). |
| D7 refusal wording | `check_repo_hygiene.py`'s refusal-wording gate is green at this baseline; 21 constants, one spelling per refusal. |
| D8 broadcast channels | Recorded scope decision: the page polls; the senders stay as the documented hook for a future push listener. |
| D9 FTPS/TLS GUI field translation | `tabs.rs:796-810` translates and fails closed; `gui_ftps_and_tls_fields_are_translated_and_fail_closed` pins it. |
| D10 silent-pass notices | The three checks emit one success notice each on master. |
| D11 one-retry live suites | The three live suites carry a bounded retry with a named notice on master. |
| D4 dead public functions | Only `sshboss-test-support` still carries `#![allow(dead_code)]`, which is its purpose. |

Rows still open from the old index are carried into the chunk list below
(C1 is D1, C2 is D2, C3 is D6).

## 2. The chunk list, by priority

Each chunk is sized to be finishable with the evidence this workspace can
produce, or states exactly which outside validation it defers. "Verified"
below always means what ran here (Python/Node gates, `pull-request-checks`
runs); Rust behaviour additionally needs the Debian/Windows/Android master
runs before it counts as product evidence.

### C1 (P1) — Commit a cargo-generated `Cargo.lock` and pin every build to it

**Why:** D1/R10. Every job currently re-resolves the whole graph from
crates.io (`tauri = "2.1"` has floated before), so the same commit can build
different code on two runs and no digest comparison between builds means
anything. Until this lands no other chunk's evidence is comparable.

**Work:** generate the lockfile with a real toolchain (a temporary
`workflow_dispatch`-only workflow on this branch, retired before merge, since
this workspace has no cargo and the network allowlist has no Rust
distribution); commit it; make `tools/run_cargo_ci.py` inject `--locked` into
every cargo command it runs; add `--locked` to the direct invocations in
`debian/rules`, `CMakeLists.txt` and `source/linux/Makefile`; record the
policy in [reproducible-build-policy.md](reproducible-build-policy.md); pin
it with a hygiene check and a tools test so a removed lockfile or a `--locked`
regression fails a suite instead of quietly re-floating.

**Done when:** `Cargo.lock` is tracked, the hygiene check and its cases pass
locally, and the PR workflow's two `cargo test` invocations run `--locked`
against the committed file.

**Cannot prove here:** that the pinned versions build on Windows/Android
toolchains; the master runs after merge are that evidence.

### C2 (P1) — Every `SOURCE_DATE_EPOCH` exporter asserts the commit epoch

**Why:** D2. The four workflow sites export `"$(git show -s --format=%ct)"`;
if that substitution ever yields an empty string, `buildStamp()`
(`ui/scripts/build.mjs:15-25`) throws `SOURCE_DATE_EPOCH must be a positive
whole number of seconds, got: ` — failing the bundle build with a message
that names neither the step nor the cause. The pin's own rule is "whatever
exports it has to export the commit's epoch".

**Work:** make each export site fail with a named assertion when the value is
empty or not a positive integer, so a broken export names itself at the step
that broke instead of downstream in esbuild.

**Done when:** all four sites assert, the tools tests that pin workflow text
still pass, and a local `SOURCE_DATE_EPOCH= npm run build` still refuses (the
bundle keeps failing closed; the workflows now refuse earlier and louder).

### C3 (P2) — The generated plan says how many uncited cases each crate has

**Why:** D6/R9. `tools/uncitable_rust_cases.py` measures 815 Rust cases, 247
of them in 51 files no suite key names; the generated
[remaining plan](remaining-parity-plan.md) reports no per-crate count, so a
reader cannot tell an uncited row from an uncitable one without running the
tool by hand.

**Work:** teach `check_upstream_parity.py --write-report` to carry a
per-crate citable/uncitable table (reusing `uncitable_rust_cases.survey`),
regenerate the plan, and add cases that pin the table's shape and its
agreement with the tool.

**Done when:** the regenerated plan shows the per-crate counts, the parity
checker's drift gate stays green, and the new cases pass in the tools suite.

### C4 (P2) — Tunneled SPICE with a separate TLS port: two loopback forwards

**Why:** R5 / `desktop.remote`. `lib.rs:12236-12238` refuses SPICE whenever a
jump tunnel is requested and the session names a separate TLS port, because
the launch path opens exactly one `LocalForwardRelay` and
`build_spice_argv`/`spice_vv_file_body` drop the TLS port when tunneled
(`remote_desktop.rs:621-680`). The viewer therefore cannot reach a
TLS-port-only SPICE server through the product's own tunnel.

**Work:** open a second relay for the TLS port, thread both loopback
endpoints into the ticket (`spice://127.0.0.1:<main>?tls-port=<tls>` and the
`.vv` equivalent), keep both relays under one tunnel id, shut both down on
launch failure and on close, report both endpoints in the tunnel listing, and
replace the refusal. Update the ledger row and [ssh-tunnels.md](ssh-tunnels.md)
to say what the two forwards do and do not promise (still loopback, still
unauthenticated to a same-host process; the TLS port is forwarded, not
terminated).

**Done when:** the refusal is gone, the proto and service cases pin the new
argv/vv shapes and the two-relay lifecycle, and the PR workflow compiles and
passes them.

**Cannot prove here:** against a real SPICE server; the master X2Go/desktop
jobs do not exercise SPICE at all, so this lands as reviewed source plus
loopback cases, not interoperability.

### C5 (P2) — Multi-source conflict preflight: record the call-site decision

**Why:** R8/D5. The function is tested and reachable only for its two
shape-independent refusals. No production job carries many sources into one
destination directory (drop queues one item per name; local copy/move is
single-source), and forcing the list into `LocalCopyOrMove` would refuse a
legitimate `merge_directories` copy.

**Work:** no code. Record the decision and the shape a future call site must
have (a multi-select local transfer into a folder as *one* queue job) here
and in the ledger row, so the next reader does not re-open it as a bug.

### C6 (P2) — GSSAPI key exchange, Android GSSAPI, jump-host delegation: decision

**Why:** R6. All three are protocol/security projects, not adapter fixes:
GSSAPI KEX needs a threat-model-approved design; Android has no system GSSAPI
runtime; delegation needs an independent reviewer this repository does not
have.

**Work:** no code. The refusals stay explicit (`url_and_raw.rs:1915`,
`capabilities.ts` defaults) and [gssapi-delegation-review.md](gssapi-delegation-review.md)
stays the recorded decision. This audit adds the priority ruling: below every
chunk above, and not started without the named approvals.

### C7 (P3) — Guarded upload resume and granted-folder moves: decisions stay

**Why:** R3/R4. FTP/SFTP cannot pin an atomic source snapshot, so upload
resume is refused rather than approximated
([transfer-resume-safety.md](transfer-resume-safety.md)); granted-folder
moves are blocked on provider capability, and the first candidate is
specified as blocked in [safe-move-contract.md](safe-move-contract.md).
Emulating either with unconditional deletion is the one implementation the
contracts forbid.

**Work:** no new refusal is added and none is lifted; the contracts are
cross-checked against the current refusal constants so the documentation
cannot drift from the code.

### C8 (P3) — Android deep links for scheme handlers

**Why:** `desktop.scheme-handlers` names "implement registration on other
intended platforms". Desktop registers per-user handlers explicitly
(`url_registration.rs`, `--install-url-handlers`); the Android manifest
(`tools/prepare_android_project.py`) carries only the share intents, so an
`sftp://` link tapped in another Android app cannot reach the URL review the
desktop performs before connecting.

**Work (bounded):** add the `ACTION_VIEW` intent filters for the schemes the
product already reviews, capture the URI in the plugin's `onNewIntent`
alongside the share staging, hand it to the page through the existing bridge
surface, and route it into the same review-before-connect dialogue the
desktop uses for `sshboss-gui URL`. Pin the manifest text and the routing
with the tools/UI suites that run in the PR workflow.

**Done when:** the repo-state cases pass; the emulator half is deferred to
the Android job on master, which this workspace cannot run.

**Fallback if the bridge surface has no honest hand-off:** record the design
and the exact blocker instead of shipping an unverifiable capture path.

## 3. What no chunk here can schedule

Unchanged from the older index, restated so no "done when" above absorbs
them: physical Android devices and Keystore variants; third-party
DocumentsProviders; production/third-party protocol servers; real desktops,
file managers and compositors; Windows symlink privilege and console control;
a KDC/Active Directory; an independent delegation reviewer. Evidence rows in
[remaining-parity-plan.md](remaining-parity-plan.md) that name those resources
stay open regardless of this audit's chunks.

## 4. Execution record

Each entry says what ran and what did not. "Ran" means in this workspace
(Python/Node gates) unless a workflow run is named.

### C1 — Cargo.lock committed; every build pinned (done)

`Cargo.lock` (7,025 lines, lockfile `version = 4`, cargo's own header) was
generated by `cargo generate-lockfile` on a real stable toolchain and
committed in `5e4c040`. The generating run could not be read back — this
workspace's network allowlist has no Rust distribution, and both run logs and
artifacts redirect to blob storage outside it — so a temporary
push-triggered workflow (`a3b88b1`, retired in the commit after the lockfile
landed) generated the file and committed it back to this branch once; its
step no-ops when the lockfile exists, so it could not loop. No checksum was
written by hand.

`tools/run_cargo_ci.py` injects `--locked` into every wrapped cargo
build/test; `debian/rules`, `CMakeLists.txt` and `source/linux/Makefile`
carry it inline; `check_repo_hygiene.py` fails a missing or hand-written
lockfile and an unlocked direct command, with cases for each shape. The
real-tree hygiene case was red exactly until the lockfile landed, then green.
**Not proven here:** that the pinned versions build on Windows and Android —
the master runs after merge are that evidence — and nothing here reviews the
resolved graph's sources or licenses
([reproducible-build-policy.md](reproducible-build-policy.md) records both).

### C2 — epoch exporters assert the commit epoch (done)

All four `SOURCE_DATE_EPOCH` export sites (two in the Android job, one each
in the Debian and Windows jobs) now fail their own step with
`::error::git show did not name the commit epoch` when the substitution is
empty or not a positive integer. `test_build_version.py` pins the four sites
and the guard's shape (empty, zero, negative and non-numeric refused; an
epoch accepted); those cases ran green here. The bundle's own fail-closed
stamp check is unchanged.

### C3 — the plan counts uncitable cases per crate (done)

`plan_report` ends with the per-crate citable/uncitable table, generated from
`uncitable_rust_cases.survey_by_file` (the same scanner the CLI tool runs, so
the two cannot disagree); at this baseline it reads 815 cases, 568 citable,
247 uncitable in 51 files, `sshboss-engine` carrying 95 of them. Two cases
pin the table's shape, its totals, its agreement with the tool, and that the
committed plan was regenerated. Ran green here; the drift gate stays green
because the table regenerates with the plan.

### C4 — tunneled SPICE carries its TLS port (done; loopback evidence only)

The refusal is gone. The launch handler opens a second
`start_local_forward_relay` over the same SSH connection for
`SpiceTlsPort`, keeps both relays in one `DesktopTunnelState` under one
tunnel id, shuts both down when the second cannot open or the launch fails,
lists `local_endpoint` and `local_tls_endpoint` in one row, and
`ticket_from_config` threads the second loopback endpoint into the viewer URI
(`spice://127.0.0.1:<main>?tls-port=<tls>&insecure=N`) and the `.vv` body.
Proto cases pin the two-forward shape, that the server's own TLS port never
appears, that a hostile second endpoint withholds the command line, and that
a non-SPICE kind never reports one; the service case pins one row with both
endpoints and one close emptying the tunnel. Ledger row `desktop.remote`,
[ssh-tunnels.md](ssh-tunnels.md) and threat-model row T1.7 now describe the
two forwards and their limits. Compilation and the new cases: the `pull-request-checks` run
47600852150 on this branch compiled the workspace `--locked` against the
committed lockfile and ran the proto and service cases green; its annotations
named the one compile error an earlier run found — a missed tuple destructure
in the tab-scoped tunnel close — which the follow-up commit fixed. **Not
proven here:** any real SPICE server; the master desktop jobs do not exercise
SPICE.

### C5 — multi-source conflict preflight: recorded, no code (done as a decision)

Re-read at this baseline: `check_local_conflicts_and_overlap` has exactly one
production caller, the conflict-decision preflight, which passes a
single-source list (`queue.rs:3411-3414`); `handle_transfer_drop`
(`lib.rs:10241`) queues each dropped name as its own single-source item; and
`QueueJob::LocalCopyOrMove` is single-source by shape. No production job
carries many sources into one destination directory, so the conflict list
stays unwired rather than being forced into a shape that would refuse a
legitimate `merge_directories` copy. The call site that would wire it is a
multi-select local transfer into a folder **as one queue job**; until that
exists, the decision recorded in the 2026-12-02 index stands.

### C6 — GSSAPI KEX / Android GSSAPI / jump delegation: decision (done as a decision)

The refusals are unchanged and explicit: `AuthGSSAPIKEX cannot be honored`
(`url_and_raw.rs:1913-1916`), `gssapiKex: false` unless overridden
(`capabilities.ts`), and the delegation review stays open in
[gssapi-delegation-review.md](gssapi-delegation-review.md). Priority ruling:
below every chunk above, and not started without the threat-model approval
and the independent reviewer those documents name. No code.

### C7 — guarded upload resume and granted-folder moves: decisions stay (done as a decision)

The refusal constants are intact at this baseline
(`GUI_UPLOAD_RESUME_UNSUPPORTED`, the two granted-folder verified-resume
constants, `GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED`,
`GRANTED_FOLDER_MOVE_UNSUPPORTED`, `lib.rs:12768-12792`) and the contracts
that forbid approximating them — [transfer-resume-safety.md](transfer-resume-safety.md)
and [safe-move-contract.md](safe-move-contract.md) — still match the code.
No refusal was lifted and none was added. The first granted-move candidate
(SAF source to remote) stays blocked on provider capability exactly as the
contract records.

### C8 — Android deep links (bounded implementation done; device evidence deferred)

The manifest registers one `ACTION_VIEW` filter (DEFAULT + BROWSABLE) for the
eleven session schemes of `url_registration::SCHEMES` — never http/https —
and a tools case pins the Python list equal to the Rust constant and the
generated manifest's filter after two idempotent preparation runs. The plugin
stages `ACTION_VIEW` data URIs (bounded, control-character-free) on load and
`onNewIntent`; `pendingLinks`/`acknowledgeLinks` mirror the share commands.
An android-gated `sshboss_take_launch_url` serves the page through the
`ShareBridge`: first reviewable URL out, that one and every unreviewable URL
acknowledged, a second well-formed URL left staged
(`split_reviewable_session_url`, pinned by a portable case in
`cli_args.rs`). The page's android platform gate is gone and ClientTest pins
an Android deep link opening the review without connecting; that case ran
green here. The portable halves — the `cli_args` split, the trait default, the desktop
stub — compiled and ran green in `pull-request-checks` run 47600852150.
**Not proven here:** the android-gated command and the Kotlin (compiled only
by the Android job, which runs on master), and any emulator or device
behavior — the intent-filter resolver itself needs a physical tap.

### Final state

All local gates green at the final commit: `check_upstream_parity.py` (with
regenerated inventory and plan), `check_repo_hygiene.py` (including the new
lockfile rule), `check_ci_test_execution.py`, `check_shared_frontend.py`,
`compile_translations.py --check`, `check_platform_conversion.py`,
`check_wayland_compatibility.py`, `python3 -m unittest discover -s
tools/tests` and `npm --prefix ui test`. The Rust changes (C4, C8) are
source-reviewed here and compiled by the `pull-request-checks` runs on this
branch: run 47600852150 is green end to end — both cargo test invocations
ran `--locked` against the committed lockfile, and the parity ledger and
tools suites passed in the same run. What that run cannot see is the
android-gated code and the Kotlin (master's Android job), and no run anywhere
has exercised a real SPICE server, a real device or an emulator for C8;
those stay with the master runs after merge.

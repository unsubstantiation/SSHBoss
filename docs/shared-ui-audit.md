# Shared UI ownership audit (completed)

Scope: source review of helper code shared between the inline page script in
`ui/web/index.html` and the typed bundle in `ui/src/`, based on merged commit
`9f155330623022d4fe5427ba4e173f7666c17032` plus the current working tree. This
is not a complete frontend audit or proof of correctness. No Rust builds or
Rust tests were run locally; verification was limited to `tsc --noEmit` and the
node UI test suites run against manually assembled bundles. Historical CI
results cover the merged commit only.

## Confirmed findings from source

### Medium: script copy could report success when copying failed

The page's `copyMoshScript` and the Remote Desktop controller's
`copyRemoteDesktopScript` both called `document.execCommand('copy')` inside a
`try` block and toasted `Script copied.` without checking the command's boolean
result. A WebView that returns `false` instead of throwing would claim the
script was copied while nothing reached the clipboard. Neither path tried the
native OS clipboard bridge that pane path copying already used. Both copies now
go through `copyScriptToClipboard` and `copyTextToClipboard` in
`ui/src/platform/`, which try the native clipboard, then the WebView clipboard
API, then the textarea fallback, and report
`Copy failed — select the script manually.` when none succeeds. The `Script
copied.` catalog key remains in the four shipped locales but is no longer
referenced by UI source; `update-translations` validates missing keys, not
unused ones.

### Medium: some file-read errors bypassed the GUI message catalog

The page's dropped-file reader threw the hard-coded English error
`Cannot read the dropped file.`, the session importer's `readPickedTextFile`
threw `Cannot read file`, and the site manager's key-file reader threw
`Could not read the file.`; none of these strings exists in the shipped GUI
catalogs, so `errorMessage()` could not translate them and Spanish, German and
French users saw English. The shared file helpers in `ui/src/platform/files.ts`
now take the caller's already-translated message, and every call site passes
`t('The file could not be read.')`, a key present in all four catalogs. The
helpers' defaults use the same catalogued key.

### Medium: five separate file-read and download implementations could drift

`vault-and-backup.ts` and `key-session.ts` each carried their own array-buffer
reader, chunked base64 encoder and download-anchor builder; `key-session.ts`
also decoded base64 inline; `site-manager.ts` and `session-interchange.ts`
each carried a `File.text()` fallback reader, and only the importer handled
UTF-16 byte-order marks. Differences in cleanup (zeroing decoded key material)
and error text were accidental rather than designed. The helpers now live in
`ui/src/platform/files.ts` (`bytesToBase64` with 0x4000-byte chunks,
`base64ToBytes`, `readFileAsArrayBuffer`, `readFileAsText`,
`readFileTextWithBom`/`decodeUtf16Units`, `readFileAsBase64`,
`downloadBlobBytes`). `downloadBlobBytes` builds the Blob from a copy of the
bytes so callers may still zero their arrays in a `finally` block; the Blob is
a synchronous snapshot either way. The controllers keep their existing API
exposure (`vault-and-backup` returns `readFileAsArrayBuffer`/`bytesToBase64`,
`session-interchange` returns `decodeUtf16Units`/`readPickedTextFile`) and
`key-session` still honours injected overrides if a host supplies them.

### Low: installer script toolbar rules were triplicated and already divergent

Mosh-to-toolbar state appeared in the page, in Remote Desktop and in
Preferences with the same status strings but two different disable rules.
Remote Desktop enabled **Reset to default** even when the editor already held
the default script and the script was not custom, and it was the only dialog
that represented the combined X2Go + XFCE preview. All three now call
`installerScriptToolbarState` in `ui/src/platform/installer-script.ts`; the
combined-preview flag remains a Remote Desktop input. Deliberate behaviour
change: Remote Desktop's Reset button is now disabled when the editor text
equals the default script and the script is not custom, matching Mosh and
Preferences. The three dialogs are covered by the existing client suites; the
shared rule is pinned in `ui/tests/SharedUiHelpers.test.mjs`.

### Low: terminal font size clamping was re-implemented in the page

The page's `readTerminalFontSize`/`saveTerminalFontSize` hard-coded the 8–32
range, rounding and storage key literals while `platform/terminal.ts` already
exported `MIN_TERMINAL_FONT_SIZE`, `MAX_TERMINAL_FONT_SIZE`,
`TERMINAL_FONT_SIZE_STORAGE_KEY` and `clampTerminalFontSize`; `TerminalWindow`
duplicated the read/persist logic as well. Both now use
`ui/src/platform/terminal-font.ts` (`createTerminalFontStore`,
`readTerminalFontSize`, `saveTerminalFontSize`). The page keeps its in-memory
remembered value across in-page terminal instances by holding one store object;
the page's existing function names remain as one-line `SSHBossCore.*` wrappers.

### Low: page-only helpers entered typed controllers only through injected deps

`translateReason`, `sideLabel`, `errorMessage`, `isSymlinkEntry`,
`isBrokenEntry`, `formatEntryDate`, `entrySortTime`, `globTokenToRegExp` and
`matchesWildcardMask` were defined only in `ui/web/index.html`. Typed
controllers (synchronization, properties-and-remote-ops, editor-modal,
checksum-tools, custom-commands, workspaces-bookmarks) received them through
each caller's dependency bag, so the page copy and the typed copies could
diverge. They now live in `ui/src/platform/messages.ts`, `entries.ts` and
`masks.ts`; the page keeps one-line wrappers that pass its translator and
locale, and controller dependency fields stay injectable for tests that pass
stubs. `custom-commands.ts` now labels custom-command scopes through the same
`sideLabel` helper instead of repeating the `Local`/`Remote` ternary.

## Checks and boundaries observed

- Clipboard writing was spread across the page (`copyTextToClipboard`,
  `copyLogContext`), `terminal-session.ts`, Remote Desktop's X2Go viewer
  clipboard receive path and both script copy handlers. These now share
  `copyTextToClipboard` in `ui/src/platform/clipboard.ts`, which looks up the
  host's `navigator.clipboard` and `document.execCommand` on every call. The
  X2Go receive path passes `textareaFallback: false` because it is background
  sync and must not move focus into a temporary textarea; the previous code
  never used that fallback there. Log context copy now tries the native OS
  clipboard first (the previous inline copy did not).
- Copy helpers read the host window (`deps.doc.defaultView` or the host passed
  by the page), matching the existing `window.URL` stubs the client test
  harness installs for downloads.
- The bundle entry `ui/src/index.ts` re-exports every new platform module; the
  page and controllers import them through existing `SSHBossCore.*` names so
  the inline-handler gate continues to see page `function` declarations.
- `ui/tests/SharedUiHelpers.test.mjs` pins base64 round-trips (including
  chunk-spanning payloads), file readers with UTF-16 LE/BE BOMs and failing
  readers, the download anchor/revoke sequence, installer script encoding,
  toolbar states, clipboard fallback ordering (including the opt-out), message
  helpers, entry predicates/dates/sort, mask matching and the font store.
- Verification run: `npm --prefix ui run typecheck` and an emulated
  `ui/verify-ui.sh` plus node suites (`node --test tests/*.test.mjs`,
  `ClientTest`, `LocalizationTest`: 214 tests, 182 localization checks, no
  script errors). Python approximations of the xtask gates found no duplicate
  top-level page functions, the required `sendTerminalBytes`,
  `openTerminalInPage` and `bootTerminalWindow` definitions still present, the
  xtask inline-handler rule finding no unresolved handler names, no uncatalogued
  literal `t()`/`tn()` keys in `ui/src`, and no raw
  `fetch(`/`__TAURI_INTERNALS__` references in the new modules (the existing
  `platform/capabilities.ts` and `platform/native.ts` hits are inside comments,
  which the xtask boundary check strips). The real `cargo xtask` gates and Rust
  tests were not run because the toolchain is not installed in this
  environment.

## Remaining work

- ~~`checksum-tools.ts`, `search-and-kud.ts` and `session-interchange.ts` still
  hold per-controller clipboard getters with injectable `clipboard` deps for
  tests; replacing them with the shared clipboard helper would remove the test
  seam, so they were left alone.~~ Superseded by the follow-up audit below:
  the getters now share `hostClipboard` in `platform/host-deps.ts` while the
  injectable `clipboard` dep remains a test seam (an injected `null` is still
  honoured as "no clipboard").
- A similarity scan of page functions against `ui/src` flagged short page
  wrappers whose call sequences also appear inside large controller factories
  (`closeTab`, `reconnectTab`, `clearFinished`, `retryTask`, `cancelTask`).
  Those are shared call patterns rather than duplicated logic and were not
  consolidated.
- Do not interpret this partial list of findings as a clean bill of health for
  other frontend helpers, page state, or the Rust service behind the UI.

---

# Follow-up audit: helper code inside `ui/src` that is not shared (2026-12-15)

Scope: a fresh duplication audit of the whole `ui/` codebase (the inline page
script in `ui/web/index.html` plus every module in `ui/src/`), run after the
findings above. The page's one-line `SSHBossCore.*` wrappers are already
shared; the remaining duplication is *inside* the typed bundle and between the
page's risk-approval loop and the controllers that grew copies of it.

## Findings

### Medium: transfer-risk approval loops were copied five times, one already divergent

The confirm-and-retry rule for transfer risks ("flag → confirm →
`accept_<flag>` → repeat the same request") is implemented independently in
five places: the page's `applyDropApprovals` (which says in its own comment
that keeping it in one place is what stops a second copy of the rules from
growing), `transfer-and-preferences.ts` (`runRemoteTransfer`: sftp copy,
directory copy, cross move, directory move), `synchronization.ts` (SAF
publication, staged publish), `s3-dav-tools.ts` (SAF publication for version
downloads) and `search-and-kud.ts` (SAF publication for keep-up-to-date). The
SAF prompt is copy-pasted word for word in four of them. The two
`directory_copy_risk` prompts had already diverged into two catalogued
strings: the page asks about "WebDAV directory copies" while the remote
transfer dialog dropped the protocol name even though the backend raises the
flag only for WebDAV-family sources in both endpoints
(`sync_and_transfer_ops.rs`, `remote_ops.rs`).

### Medium: injected host-deps fallbacks were re-implemented per controller

Sixteen controller factories repeat the same "injected stub else global"
closures: `deps.doc ?? document` (in four shapes: `getDoc()`, `doc()`, eager
`const doc`, and the tolerant variant in `transfer-and-preferences.ts`),
`deps.confirmDialog ?? confirm` (nine copies, plus one `confirmFn` spelling in
`transfer-and-preferences.ts`), `deps.promptDialog ?? prompt` (six copies),
the injectable clipboard getter (three copies), and `deps.win ?? window`
(three copies). The fallbacks had already drifted: `checksum-tools.ts` guards
`typeof prompt === 'function'`, `s3-dav-tools.ts` guards
`typeof window.confirm`, the others use the bare globals; `custom-commands.ts`
and friends capture the document eagerly at factory time (which would throw in
a document-less host) while others wrap it in a getter. None of the page
controllers' callers pass these seams - only tests do - so the duplication is
purely the fallback logic.

### Low: `TerminalKeyEvent` and `KeyEventLike` are one interface written twice

`platform/terminal-input.ts` and `platform/terminal-session.ts` each declare
the same structural key-event interface under different names.

### Low: `DesktopCheckData` shadows the shared `DesktopCheckResponse`

`components/remote-desktop-ui.ts` declares a local `DesktopCheckData` that is a
partial copy of `types/api.ts`'s `DesktopCheckResponse`. The copy exists
because the shared type is missing the `desktop`, `desktop_checked` and
`error` fields the service actually returns
(`desktop_and_terminal.rs` builds `desktop_checked` and `desktop` into every
check reply). The two copies can now drift field names independently.

### Low: monitor's `formatBytes` collides with the page's `formatBytes`

`components/monitor.ts` exports `formatBytes` = `formatByteCount(bytes,
{binary: true})`, while the page's `formatBytes` (the dep every controller
receives) is `formatByteCount(bytes, {locale})`. Same name on the same
`SSHBossCore` namespace, different units.

## Chunk list (worked through below)

1. `platform/host-deps.ts`: shared host-deps fallbacks and the dep function
   types (`ConfirmDialog`, `PromptDialog`, `ClipboardWriterLike`), adopted by
   all controllers; `confirmFn` renamed to `confirmDialog` in
   `transfer-and-preferences.ts` and `vault-and-backup.ts` (tests updated).
2. `platform/transfer-risks.ts`: one risk flag vocabulary, one set of prompt
   messages and one `sendAcceptingRisks` loop, adopted by the four controllers
   and by the page's `applyDropApprovals` (whose public shape the client
   suites pin). Deliberate behaviour change: the remote transfer dialog's
   `directory_copy_risk` prompt becomes the page's "WebDAV directory copies"
   wording (the flag is raised only for WebDAV-family sources on both
   endpoints); the superseded catalog string stays in the locales, which
   `update-translations` tolerates.
3. Shared tab-pane activation (`activateTabPane`, `setTabButtonActive`) for
   `switchSiteFormTab`, `switchPrefTab` and the mobile bottom nav.
4. `TerminalKeyEvent` becomes an alias of `KeyEventLike`.
5. `DesktopCheckResponse` gains `error`, `desktop`, `desktop_checked`;
   `remote-desktop-ui.ts` uses `Partial<DesktopCheckResponse>` instead of its
   local copy.
6. monitor's `formatBytes` becomes `formatBinaryBytes` in `platform/format.ts`.
7. This document updated with results.

## Results

All seven chunks are complete. What changed per chunk:

1. **`platform/host-deps.ts` (new).** One implementation of "injected stub
   else global" for the document, window, `confirm`, `prompt` and the
   clipboard writer: `hostDocument`, `optionalHostDocument`, `hostWindow`,
   `hostConfirm`, `hostPrompt`, `hostClipboard`, plus the shared
   `ConfirmDialog`/`PromptDialog`/`ClipboardWriterLike` dep types. The
   stricter guarded fallbacks won: `hostConfirm` answers `false` and
   `hostPrompt` answers `null` where no global exists (the behaviour only
   `checksum-tools.ts` and `s3-dav-tools.ts` had), and the eager
   `deps.doc ?? document` captures became safe in a document-less host.
   Sixteen controllers now use the helpers; each keeps its own local names
   (`askConfirm`, `confirmUser`, `promptUser`, `getDoc`, `getWin`) so call
   sites and the injected test seams are unchanged. The inconsistent
   `confirmFn` seam in `transfer-and-preferences.ts` and `vault-and-backup.ts`
   is spelled `confirmDialog` like everywhere else; the four test call sites
   were updated. Pinned in `ui/tests/SharedUiHelpers.test.mjs`.
2. **`platform/transfer-risks.ts` (new).** `TransferRiskFlag` (eight flags),
   `TransferRiskFlags`, `TransferRiskApprovals`, `transferRiskMessage` (the
   canonical prompt per flag, kept as literal t() arguments so the catalog
   check still sees them) and `sendAcceptingRisks` (send → confirm each raised
   risk in order → repeat with one more `accept_<flag>`, refusing stops
   without a retry, an optional `stopWhen` hands control back). Adopted by
   `s3-dav-tools.ts`, `search-and-kud.ts`, `synchronization.ts` (SAF +
   staged publish) and `transfer-and-preferences.ts` (sftp copy, directory
   copy, cross move, directory move). The page's `applyDropApprovals` keeps
   its pinned public shape and its directory-conflict/overwrite flows but
   asks its four risks through `SSHBossCore.sendAcceptingRisks` with
   `stopWhen: pending_conflict_operation`; `loadApprovalDecision` in
   `TransportAndPlatform.test.mjs` binds the real helper into the extracted
   page code so the tests exercise the shared rule set. Deliberate behaviour
   change: the remote transfer dialog's `directory_copy_risk` question is now
   the page's "WebDAV directory copies are not snapshots..." wording; both
   strings remain catalogued and the backend raises the flag only for
   WebDAV-family sources on both endpoints (`sync_and_transfer_ops.rs`,
   `remote_ops.rs`). Pinned in `ui/tests/SharedUiHelpers.test.mjs`.
3. **`platform/html.ts`: `TabStripElement`, `setTabButtonActive`,
   `activateTabPane`.** `switchSiteFormTab` and `switchPrefTab` are now
   three-line id maps over the shared walk, and the mobile bottom nav shares
   the button state pair. Pinned in `ui/tests/SharedUiHelpers.test.mjs`.
4. **One key-event type.** `TerminalKeyEvent` in `platform/terminal-input.ts`
   is the single definition (it already owned the input side); `KeyEventLike`
   in `platform/terminal-session.ts` is now an alias, keeping both public
   names. `terminal-session.ts` already imported `terminal-input.ts`, so this
   adds no module cycle.
5. **One desktop-check type.** `DesktopCheckResponse` in `types/api.ts` gains
   the `desktop`, `desktop_checked` and `error` fields the service actually
   returns (`desktop_and_terminal.rs` builds the first two into every check
   reply); `remote-desktop-ui.ts`'s local `DesktopCheckData` is now
   `Partial<DesktopCheckResponse>`.
6. **`formatBinaryBytes` in `platform/format.ts`.** The monitor's
   `formatBytes` moved beside `formatByteCount` under a name that says it
   formats binary units, so it can no longer be confused with the page's
   locale-based `formatBytes` (the dep every controller receives) on the
   `SSHBossCore` namespace. `platform/transfer-status.ts` lost its backwards
   `components/monitor.js` import. Invalid counts still read `N/A`.

Verification (2026-12-15, this environment has no Rust toolchain, so the
`cargo xtask` gates were approximated in source and the node suites were run
against an emulated `ui-build`):

- `npm --prefix ui run typecheck` (tsc 7 strict) clean.
- `node --test tests/*.test.mjs`: 217 tests, 0 failures.
- `node tests/ClientTest.cjs dist/index.html`: all cases, no script errors.
- `node tests/LocalizationTest.cjs dist/index.html`: 182 localization checks.
- Python approximations of the xtask gates: no duplicate top-level page
  functions; `sendTerminalBytes`, `openTerminalInPage`, `bootTerminalWindow`,
  `isTerminalCapturingKeys` and `focusCliInput` still defined; all 241 inline
  handler names resolve against page + `ui/src`; no uncatalogued literal
  t()/tn() keys in the page or `ui/src` (the one `t('...')` pattern a doc
  comment briefly introduced was reworded so the literal extractor cannot
  see it); all 155 referenced `/api/...` endpoints and 124 method/path pairs
  are routed in `sshboss-service`; `ui/web/index.html` still loads no
  standalone external JS. The real `cargo run -p sshboss-xtask --
  check-shared-frontend`, `check-font-policy`, `update-translations --check`
  and the Rust test suites still need CI or a toolchain-equipped host.
- No raw `fetch(`/`__TAURI_INTERNALS__` references were introduced; the new
  modules touch `globalThis`/`navigator` only through the documented
  fallbacks.

Remaining unshared patterns observed and deliberately not consolidated:
the page wrapper call sequences from the earlier audit (`closeTab`,
`reconnectTab`, `clearFinished`, `retryTask`, `cancelTask`), and the
per-component `*ElementLike` DOM stubs, which are intentionally minimal
per-controller test seams rather than copies of one supertype. The
per-controller `formatBytes`/`sideLabel`/`errorMessage` deps stay injected
because the page owns their locale-aware implementations.

---

# Follow-up audit: remaining GUI save/error helpers (2026-12-15)

Scope: another review of shared-vs-local logic across `ui/web/index.html` and
all `ui/src/` modules. This pass compared repeated request workflows and
error conversion routines, in addition to checking existing platform helpers
for bypasses. It is a focused source audit, not a claim that every line of the
front end is duplicated or that backend/native platform code should be merged.

## Findings and workable chunks

1. **Installer script save workflow (medium, completed).** The Mosh dialog in
the page and the typed Remote Desktop controller both performed the same
script validation (non-empty and no NUL), POST failure handling, localized
error toast, network-error toast and newline normalization of the returned
script. Their state updates differ, but this common request contract had no
single owner. Added `requestInstallerScriptSave` to
`ui/src/platform/installer-script.ts` and used it from both save paths. The
callers still own their endpoint payloads, metadata mutation, toolbar refresh,
and success notification. Save success and failure behavior is pinned in
`ui/tests/SharedUiHelpers.test.mjs`.

2. **Thrown error text (low, completed).** The key/session import controller
had a local message-property extractor, while the monitor repeated the
`Error.message ?? error` conversion at each catch site. Added
`thrownMessage` to `ui/src/platform/errors.ts` and adopted it in both modules;
this is separate from `errorMessage`, which applies a localized fallback to
server diagnostics and intentionally has different semantics. The shared
format is pinned in `SharedUiHelpers.test.mjs`.

## Deliberately local responsibilities

- Installer script *state* mutation is not shared: Mosh, X2Go and desktop
  install flows update different response fields and only the dialog knows
  which cached probe state to refresh.
- Per-controller `*ElementLike` interfaces remain small, controller-specific
  test seams rather than growing a broad, over-permissive DOM supertype.
- Desktop, Android and WebView clipboard/window integrations retain their
  capability-specific implementations; only their common contracts and safe
  fallbacks are shared.
- Short page wrappers around controller actions remain adapters, not duplicated
  business logic. The prior audit's wrapper patterns and locale-owned
  formatting helpers remain unchanged.

## Verification

- `npm --prefix ui run typecheck` passes with strict TypeScript settings.
- `node --test ui/tests/*.test.mjs`: 219 tests pass.
- Bundles were generated with the repository-pinned esbuild settings and the
  page assembled locally with GUI locale catalogs for the Node suites. The
  Rust `cargo xtask ui-build` command itself could not run because Cargo is
  not installed in this environment. The emulated page was assembled with a
  valid build stamp and locale catalogs; `ClientTest.cjs` completes without
  script errors and `LocalizationTest.cjs` passes all 182 checks.

---

# Full-codebase follow-up audit (2026-12-15)

Scope: reviewed the application frontend and Rust workspace (`sshboss-engine`,
`sshboss-proto`, `sshboss-service`, `sshboss-platform`, `sshboss-tauri`,
test-support, and xtask) for repeated production logic that has one clear
owner. Exact-line scans were used as leads, then candidates were checked in
context so protocol-specific behavior and test doubles were not merged just
because they looked alike.

## Workable chunks and results

1. **Checksum response assembly (service, completed).** Local and remote
   checksum handlers independently collected result names, formatted the GNU
   manifest, chose a default filename, and assembled the same response. Added
   `commander_logic::build_checksum_results_reply`; both handlers now delegate
   response construction to it. Existing per-file checksum work and logging
   remain with their local/remote providers. The existing checksum logic test
   now pins the complete response shape.
2. **Bounded SSH key text reading (engine/service, completed).** The engine's
   vault staging and service interchange code contained the same bounded read,
   UTF-8 validation, size checks and optional public-sidecar handling. The
   engine functions are now public and are imported by service interchange;
   the duplicate service definitions were removed. Added engine tests for the
   size limit, invalid UTF-8 and absent sidecar.
3. **URI and XML escaping (protocols, completed).** S3 and WebDAV each held
   byte-wise RFC 3986 path escaping, and both repeated the five-entity XML
   escape routine. New internal `proto::uri` and `proto::xml` modules own
   those primitives. S3 keeps thin named adapters for its path/query call
   sites, and WebDAV uses the shared path function; decoding and protocol
   request/signature behavior remain local. Unit tests cover UTF-8, reserved
   bytes, path separators and XML entities.
4. **SSH jump setup (protocols, completed).** SCP and SFTP duplicated
   direct-vs-jump destination setup and its failure cleanup; FTP, WebDAV and
   S3 also repeated jump-host plus SOCKS-relay setup. Added
   `connect_ssh_with_optional_jump` and `connect_socks5_jump_relay` to
   `proto::tunnel`; all five protocol clients now use the shared setup while
   retaining their distinct session initialization, proxy configuration and
   lifecycle handling.
5. **Downloaded-file attributes (engine/queue, completed).** The engine and
   queue each applied the same `TransferFlags` permission/timestamp rules and
   reported failures as host warnings. Made the engine's
   `apply_downloaded_attrs` shared and adopted it in both queue conversion
   paths; queue-only copies were removed.
6. **Recursive timestamp safety bounds (service, completed).** Local and
   remote recursive touch handlers had independent definitions of the same
   depth and entry caps. Moved the shared values into `recursive_touch.rs`;
   filesystem/SFTP traversal and provider-specific errors remain separate.
7. **Frontend helpers (completed in the preceding focused pass).** Shared
   installer-script save validation/request handling across Mosh and Remote
   Desktop, and shared thrown-error formatting for key/session import and
   monitoring; details and tests are in the previous section.

## Similarities intentionally left local

- The local and remote recursive-touch walkers still have different I/O,
  path, symlink and provider failure semantics. Their caps now share one
  source, but abstracting the walkers would add an async provider framework
  without consolidating the actual work safely.
- Linux/Android/Windows private-file creation follows one API contract but
  needs OS-specific permissions, no-follow/reparse handling, error behavior
  and cleanup; those sys implementations are intentional adapters.
- `sshboss-engine` XML-log attribute/text escaping remains distinct from the
  protocol XML request helper: the log path preserves attribute whitespace as
  character references and strips invalid XML 1.0 controls, which are not the
  same contract as escaping request text.
- Test-support protocol servers and their fixtures have overlapping wire
  framing but implement different protocols and failure cases. Test doubles
  remain explicit rather than being hidden behind a broad mock server.
- UI DOM test seams and page/controller adapters remain component-specific;
  shared browser/native behavior is already extracted in the existing
  platform modules.

## Verification and limits

The UI verification from the focused pass remains green: strict TypeScript
check, 219 Node tests, client harness with no script errors, and 182
localization checks. `git diff --check` is clean. Rust source was reviewed and
Rust unit tests were added for the extracted pure helpers, but Rust builds and
tests could not be executed because Cargo/rustc are not installed in this
environment. Run the workspace Rust test suite in CI or on a toolchain-equipped
host before merging.

---

# UI/GUI follow-up audit (2026-12-15)

Scope: a further pass over `ui/web/index.html` and `ui/src/`, looking for
remaining copies after the platform-helper and request-flow work above.

## Workable chunks and results

1. **UTC table timestamps (low, completed).** Site Manager's last-connected
   hint and the S3 version list separately converted Unix seconds to the same
   compact UTC `YYYY-MM-DD HH:mm:ss` string. Added `formatUtcTimestamp` to
   `platform/format.ts` and adopted it in both controllers. Their empty-value
   decisions remain at their call sites. The helper and invalid-epoch
   behavior are covered in `SharedUiHelpers.test.mjs`.
2. **Thrown-error display (medium, completed).** `thrownMessage`, added in the
   preceding pass for Monitor and key/session import, was still bypassed by
   Local Roots, OS drops and seven vault/backup error handlers. Those callers
   now share the same message-property extraction rather than carrying their
   own `Error instanceof` / `message ?? error` variants. Existing UI suites
   exercise these controller paths; the helper test covers Error, message
   objects, and primitive values.

## Verification

- `npm --prefix ui run typecheck` passes.
- `node --test ui/tests/*.test.mjs`: 220 tests pass.
- The local emulated UI bundle passes `ClientTest.cjs` without script errors
  and `LocalizationTest.cjs` with all 182 checks.

Remaining page wrappers, per-controller DOM test interfaces, and locale-aware
entry/byte formatting continue to be deliberate ownership boundaries; this
pass found no additional business-logic helper that could be moved without
collapsing distinct controller state or host behavior.

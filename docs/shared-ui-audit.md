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

---

# Follow-up audit: remaining shared-code candidates across UI and Rust (2026-12-15)

Scope: a fresh duplication audit of the whole repository after the passes
above. The frontend was scanned mechanically (exact and identifier-blinded
clone detection over every `function` in `ui/src` and the inline page script,
plus targeted greps for re-implemented helpers); the Rust workspace was scanned
the same way over all 3,571 function bodies in `crates/` using a parse tree, so
candidates were found by structure rather than by eye. Every candidate below
was then read in context before being chosen or rejected.

## Findings

### The frontend is close to fully shared

After the four earlier passes, the typed bundle and the page contain no
cross-file function clone of five or more lines (exact or identifier-blinded),
and the test suite's only repeated code is file-header boilerplate. Three
small remnants remained and are chunked below: two bounded base64 decoders,
five copies of the injected-clipboard try/catch, and the page's two terminal
copy functions.

### Medium: percent-decoding existed five times with two behaviours

`percent_decode` (or an exact copy under another name) was implemented
independently in `sshboss-platform` (`percent_decode_saf`, `pub(crate)`),
`sshboss-proto`'s WebDAV client, `sshboss-engine`'s importers, and
`sshboss-service`'s query parser, plus a decode-then-take-the-last-path-segment
variant in `sshboss-tauri`'s Android bridge. The platform, WebDAV, importer and
tauri copies were byte-for-byte the same algorithm; the service copy additionally
maps `+` to space because it parses `application/x-www-form-urlencoded` query
strings. `sshboss-platform` is already a dependency of proto, engine, service
and tauri, so it can own the primitive without changing the dependency graph.

### Medium: `constant_time_bytes_eq` existed three times

`sshboss-platform`'s automation-token check, `sshboss-engine`'s vault staging
and `sshboss-service`'s interchange each carried their own identical
length-guarded XOR compare. Platform is again the lowest common dependency, so
one `pub` implementation there serves all three.

### Medium: hex encoding existed twice inside `sshboss-crypto` plus a third copy in engine

`sshboss-crypto` defined `hex_encode`/`hex_decode` in `digests.rs` and again in
`lib.rs` (the only difference was one redundant `let bytes = ...` line), and
`sshboss-engine`'s `url_and_raw.rs` carried a third decoder with a `Result`
return type over the same loop.

### Medium: xtask smoke helpers were copied across five modules

`create_temp_dir` (an identical `RUNNER_TEMP` + pid + nanos + sequence loop)
existed in `desktop_smokes.rs`, `desktop_uri_smoke.rs` and `android_smoke.rs`;
`struct TempDirGuard` with its identical `Drop` existed in `desktop_smokes.rs`,
`desktop_uri_smoke.rs` and `packaging_smokes.rs`; `desktop_vault_smoke.rs`
carried a fifth copy of the same allocation loop under the name
`create_temp_root`.

### Medium: `local_destination_identity` was implemented twice in `sshboss-service`

`queue.rs` and `sync_and_transfer_ops.rs` each defined the same method on
different structs: stat through `LocalFs` for a granted folder, else
`symlink_metadata` for a native path, both feeding the shared
`destination_identity`.

### Low: FTP and SFTP parsed their identity tags twice, and tore their tunnels down five times

`parse_ftp_etag` and `parse_sftp_etag` differ only in the scheme prefix and the
protocol word in three error strings. The relay-then-jump teardown tail was
byte-identical in the S3, WebDAV and FTP clients, and the jump-only part was
repeated in SCP and SFTP.

### Low (frontend): two bounded base64 decoders

`kdrive-viewer-session.ts` and `rdp-service-viewer.ts` implement the same
checked decode (shape check, size cap, `atob`, `btoa` round-trip, byte copy)
with different message strings and one empty-payload difference.

### Low (frontend): five copies of the injected-clipboard try/catch

Checksum copy, search path/results copy and host-key pin/session URL copy each
re-implemented "ask the injected clipboard writer, swallow the failure" before
deciding what to toast.

### Low (frontend): the page's terminal copy functions

`copyTerminalAllText` and `copyTerminalSelection` are the same toast-and-catch
body around two different view calls.

## Workable chunks

1. `sshboss-platform::percent_decode` becomes the single percent-decoder;
   WebDAV, engine importers, the service query parser (keeping `+` as space)
   and the tauri Android bridge adopt it. The test-support and
   `proto/tests` copies stay as deliberate test-double boundaries.
2. `sshboss-platform::constant_time_bytes_eq` becomes the single
   implementation; engine vault staging and service interchange import it.
3. `sshboss-crypto::digests` owns `hex_encode`/`hex_decode`; the `lib.rs`
   copies are deleted and engine's `url_and_raw::hex_decode` delegates.
4. New `sshboss-xtask` `smoke_support` module owns `create_temp_dir` and
   `TempDirGuard`; the five modules above adopt it.
5. One `local_destination_identity` free function next to
   `destination_identity` in `sshboss-service`'s `queue.rs`; both struct methods
   delegate to it.
6. New internal `sshboss-proto` `identity` module owns
   `parse_identity_etag`; FTP and SFTP adopt it.
7. `sshboss-proto::tunnel` gains `close_jump` and `close_relay_and_jump`;
   S3, WebDAV, FTP, SCP and SFTP adopt them.
8. `decodeBoundedBase64` in `ui/src/platform/files.ts`; the KDrive viewer
   session and the RDP service viewer adopt it.
9. `writeClipboardText` in `ui/src/platform/clipboard.ts`; the checksum, search
   and session controllers adopt it.
10. The page's terminal copy functions share one body while keeping both
    inline-handler names.
11. This document updated with results.

## Deliberately left local

- `android.rs` and `linux.rs` private-file/fifo/default-dir helpers are
  byte-identical in places, but the two modules are mutually exclusive
  `cfg(target_os)` targets and the earlier full-codebase pass already
  documented OS adapters as intentional. They are never co-compiled.
- The three engine `unescape_*` functions implement different escape
  grammars (`\n\r\t\\` with backslash kept for unknown, `\n\r\t` with the
  backslash dropped for unknown, and `\\`/`\"` only); sharing them would need
  a rule table that obscures the format differences.
- `restore_journal::read_file` and `vault_keys::read_file` share structure but
  not their user-visible error strings or their `Zeroizing`/plain return types.
- test-support's `exec_request`/`subsystem_request` and the `proto/tests`
  percent-decoder are test doubles for different servers; the earlier pass
  deliberately kept them explicit.
- SCP's and SFTP's `connect` tails diverge in failure cleanup (SFTP
  disconnects the SSH connection first, SCP does not) and in their
  `from_ssh_connection` signatures; the difference is noted here rather than
  merged blind.
- `remote_desktop.rs`'s `close` tears down jump and SSH in a different order
  over differently named fields.
- xtask's `create_smoke_root` uses idempotent `create_dir_all` without the
  uniqueness loop, and its `sha256_upper_hex` is case-different from
  `android_smoke`'s `sha256_hex_file`; both are left alone rather than
  changing smoke-test behaviour that this environment cannot execute.
## Results

All eleven chunks are complete. What changed per chunk:

1. **`sshboss-platform::percent_decode` (was `percent_decode_saf`).** The
   platform copy is now `pub` under the general name and its SAF-internal
   callers were renamed with it. WebDAV deleted its copy and imports the
   shared one; the engine importers' `percent_decode_utf8` is gone in favour
   of the same import; `sshboss-service`'s `parse_query` now calls
   `percent_decode_form`, a wrapper that maps `+` to space before the shared
   decode (the form-urlencoded behaviour it always had); the tauri Android
   bridge's `urlencoding_decode` keeps its last-path-segment tail over the
   shared decode. No behaviour changed. The strict decoders
   (`percent_decode_strict` for session URLs, xtask's D-Bus address
   `percent_decode`) reject malformed escapes by contract and stay local, as
   do the test-support and `proto/tests` test-double copies.
2. **`sshboss-platform::constant_time_bytes_eq`.** The platform copy is now
   `pub` with a doc comment; engine vault staging and service interchange
   deleted their identical copies and import it. The automation-token check
   keeps using it in place.
3. **Hex encoding has one owner.** `sshboss-crypto`'s `lib.rs` copies of
   `hex_encode`/`hex_decode` were deleted in favour of `crate::digests`;
   engine's `url_and_raw::hex_decode` keeps its `Result` signature as a
   one-line delegation to `sshboss_crypto::digests::hex_decode`.
4. **`sshboss-xtask` `smoke_support` (new).** Owns `create_temp_dir` (the
   `RUNNER_TEMP` + pid + nanos + sequence loop) and `TempDirGuard` (`new`,
   `path`, `Drop`). `desktop_smokes`, `desktop_uri_smoke`, `android_smoke`,
   `packaging_smokes` and `desktop_vault_smoke`'s `create_temp_root` use it;
   the seven local definitions and the `SystemTime`/`UNIX_EPOCH` imports that
   only served them are gone. Deliberate behaviour notes: `android_smoke`'s
   allocation error now reads `create temp dir {path}` rather than
   `create {path}`; `packaging_smokes`' guard now allocates a unique
   `{prefix}-{pid}-{nanos}-{seq}` directory instead of an idempotent
   `{prefix}-{pid}-{nanos}` one (its `new`/`path` API is unchanged); the
   atspi root's final allocation error text moved with it.
   `windows_container_gui_smoke`'s `create_smoke_root` and
   `windows_automation_smoke`'s tree builder keep their own idempotent
   semantics (listed above).
5. **One `local_destination_identity`.** A
   `pub fn local_destination_identity(local_fs: &dyn LocalFs, path: &str)`
   now sits beside `destination_identity` in `sshboss-service`'s `queue.rs`;
   the `QueueManager` and `CommanderService` methods are gone and their five
   call sites pass `self.local_fs.as_ref()` directly.
6. **`sshboss-proto` `identity` (new, internal).**
   `parse_identity_etag(etag, scheme, label)` owns the quoted
   `"scheme:size:mtime"` parse with protocol-labelled errors; FTP and SFTP
   deleted their parsers and pass `"ftp:"`/`"FTP"` and `"sftp:"`/`"SFTP"`.
7. **`sshboss-proto::tunnel` teardown helpers.** `close_jump` and
   `close_relay_and_jump`; the S3, WebDAV and FTP relay-then-jump tails
   (FTP's after its `QUIT`) and the SCP and SFTP jump-only tails now call
   them, in their original order.
8. **`decodeBoundedBase64` (`ui/src/platform/files.ts`).** Shape check, size
   cap, `atob`, `btoa` round-trip and byte copy with per-stage messages
   (`BoundedBase64Errors`) and an `allowEmpty` flag. The KDrive viewer
   session's four decode sites and the RDP service viewer's chunk decode
   adopt it. Deliberate behaviour change: a KDrive payload whose characters
   are not base64 now fails with the session's `Invalid base64 payload.`
   error instead of leaking the DOMException `atob` throws (no test asserted
   the leak).
9. **`writeClipboardText` (`ui/src/platform/clipboard.ts`).** Answers
   `false` for a missing writer, a missing `writeText` or a rejected write
   instead of throwing. The checksum manifest copy, the search path and
   results copies, the host-key pin copy and the session URL copy lost their
   private try/catch blocks and keep their existing toast choices and
   fallbacks (the verify textarea, the raw text, the field selection).
10. **The page's terminal copy.** `copyTerminalText(source)` owns the shared
    body (fetch the text, the one toast triple, and the selection-bar refresh
    only for selections); `copyTerminalAllText` and `copyTerminalSelection`
    remain as the two inline-handler names with their original ordering of
    blur/focus, empty-view early return and cleanup.
11. **This document.**

## Verification

Frontend (run in this environment):

- `npm --prefix ui run typecheck` (strict tsc) clean after every chunk.
- `node --test ui/tests/*.test.mjs`: 222 tests pass (220 before; the two
  new cases pin `decodeBoundedBase64`'s stages and `writeClipboardText`'s
  answers).
- The bundle was rebuilt with the repository-pinned esbuild settings through
  an emulated `ui-build` (Cargo is not installed here; the emulation mirrors
  `crates/sshboss-xtask/src/ui_build.rs`: the three esbuild invocations, the
  asset copy, the GUI catalog injection and the script assembly).
  `node tests/ClientTest.cjs dist/index.html` completes with no script
  errors and `node tests/LocalizationTest.cjs dist/index.html` passes all
  182 localization checks.
- Python approximations of `cargo xtask check-shared-frontend`: all 241
  inline handler names resolve against the page plus `ui/src`; no duplicate
  top-level page functions; `sendTerminalBytes`, `openTerminalInPage`,
  `bootTerminalWindow`, `isTerminalCapturingKeys` and `focusCliInput` are
  still defined; every literal `t()`/`tn()` key decodes into all four
  catalogs; no new raw `fetch(`/`__TAURI_INTERNALS__` references; no
  `/api/` strings added or removed.

Rust (review-only in this environment):

- Cargo/rustc are not installed and cannot be fetched here, so the workspace
  was not compiled or tested locally. Every edited file was re-parsed with a
  Rust grammar (tree-sitter) and is syntactically clean; each refactor was
  checked against its call sites by exhaustive grep (no remaining reference
  to any removed name), against the dependency graph for each new import
  (platform → proto/engine/service/tauri, crypto → engine, tunnel → the
  protocol clients), and against the workspace lints (`unused_imports` and
  `dead_code` are denied) — the five files that lost their only
  `SystemTime`/`UNIX_EPOCH` user had those imports trimmed in the same
  edit. Run the workspace Rust test suite in CI or on a toolchain-equipped
  host before merging.

---

# Follow-up audit: remaining duplicate helpers in Rust crates and the UI bundle (2026-12-15)

Scope: a structural duplication pass over the whole workspace after the passes
above. Every `fn` body in `crates/**/*.rs` was parsed with a Rust grammar and
compared (exact and identifier-blinded) to find functions that share a body,
then each candidate was read in context (callers, wording of error strings,
test assertions) before being accepted or left local. The frontend was
re-checked for repeated DOM-selection snippets that earlier passes did not
cover. No Rust compiler was available in this environment; Rust findings are
source-review results verified by re-parsing and exhaustive grep, not by a
build.

## Findings

### Medium: date conversion duplicated between platform, proto, engine and test-support

`civil_from_days` (days since the Unix epoch to a civil `(year, month, day)`)
exists in four crates: `sshboss-platform::terminal` (private), `sshboss-proto`'s
listing formatter (`pub`), `sshboss-engine`'s offline OTP vault (private), and
`sshboss-test-support`'s HTTP/1 date helper (same algorithm with an `i64`
return). The platform copy is the lowest common dependency of the other three,
so it becomes the canonical function and the other three adopt it.

### Medium: FTP and SFTP conditional downloads repeat the same flow

`download_if_match` in the FTP and SFTP clients has the same stat/download/stat
body; only the scheme prefix and the protocol name inside the error strings
differ, and `parse_identity_etag` already takes both as parameters. The shared
flow moves next to `parse_identity_etag` in `sshboss-proto`'s internal
`identity` module; `verify_prefix_if_match`, whose FTP and SFTP variants
genuinely differ, stays per-protocol.

### Medium: three wildcard matchers with two behaviours

`sshboss-engine::lib` has a private byte-wise case-insensitive `glob_match`
backing `filemask_matches`; `filemask` exposes `matches_wildcard` (character
based, Unicode case-folding optional); `importers` has a third, case-sensitive
character matcher `simple_glob_matches`. The importer's matcher matches
`matches_wildcard`'s case-sensitive mode and is routed to it, so import
filters and command masks share one matcher. The byte-lowered host-mask matcher
is a different contract (ASCII bytes, `*`/`?` only) and stays in `engine/lib.rs`.

### Medium: three boolean-token parsers in engine and proto

`url_and_raw.rs`'s `parse_zero_one` (`0`/`1`), `connect.rs`'s `remote_dns`,
`session_store.rs`'s strict INI toggle, `script`'s raw-transfer boolean parser
and the remote-desktop option parser each accept a slightly different token
set with the caller's own default and message. The token sets are shared data:
they move to `sshboss-types` as `pub` predicates, and each caller keeps its
default, its trimming and its error strings.

### Medium: protocol-scheme predicates repeated across engine files

`is_ssh_scheme`, `is_ftp_scheme`, `is_webdav_scheme` and `is_desktop_scheme`
are free functions in `url_and_raw.rs` and are redefined in `transfer.rs` and
`raw_settings.rs`; none has a caller outside `sshboss-engine`. `ProtocolScheme`
already carries predicates (`is_remote_desktop`, `desktop_over_ssh`), so these
become inherent methods on it and the engine copies are deleted.

### Medium: resolved-backup category list written three times

`backup.rs` (`SUPPORTED`), `container_credentials.rs` (`SUPPORTED`) and
`portable_backup_document.rs` (`CATEGORIES`) each list the same seventeen
resolved-backup categories. `portable_backup_document.rs` is the owner of the
portable document schema, so it publishes the one list the other two import.

### Low: shared 10-character permission formatter outer wrapper

`filemask.rs`'s `format_permissions_10` and `format_permissions_9`, and
`proto`'s `permissions_string` each render a mode string; the 10-character
form takes the file-type character from the entry. Only the 9-character body
is shared between engine and proto where both reach it; the prototypes stay
where they are.

### Low: `RemoteSession` boilerplate repeated by the protocol clients

The SCP/SFTP/WebDAV/FTP/S3 session impls repeat the same small bodies:
`close` delegating to `tunnel::close_jump` / `close_relay_and_jump`,
`checksum` calling `sftp::checksum_by_download`, the FTP/WebDAV `symlink`
refusal, and the SCP/SFTP `observed_host_key`. These are one-line delegations
to shared `pub(crate)` helpers in `sshboss-proto`; FTP's `close` still sends
`QUIT` before tear-down and keeps its own body.

### Low: custom-command template parsing split between `commander_logic` and `ops`

`ops.rs` carries tuple-returning copies of the `!?prompt?default!` scanner
(`names_single_operand`, `names_group_operand`, `template_names_a_file`) while
`commander_logic.rs` already owns the structure-aware version
(`CustomTemplate`, `custom_template_names_file`, `extract_custom_command_prompts`,
`preview_custom_command_text`). `ops`'s public entry points keep their
signatures and delegate to `commander_logic`.

### Low: xtask smoke helpers and hash helpers

`ui_build.rs` and `cargo_resolution.rs` each carry an identical `sha256_hex`;
`android_smoke.rs` has `sha256_hex_file`; `shared_frontend.rs` and
`translations.rs` each walk `.rs` files (`collect_rs_files`, one fallible); the
lock-holding probes are copied across three smoke modules, and `tail_lines` is
identical in `desktop_smokes.rs` and `live_kerberos_ci.rs`. They move to
`smoke_support` (or the existing hash helper) and the local copies are
deleted.

### Low: INI value escaping duplicated in two engine modules

`session_store.rs` and `sync_planner.rs` each escape INI state values the same
way; the unescapers differ (the planner's drops unknown backslashes and keeps
a trailing one), so only the escaper is shared.

### Low: SFTP status packets duplicated in test-support

`sshboss-test-support`'s library helper and its filesystem SFTP server each
build the `SSH_FXP_STATUS` packet by hand from the same four fields.

### Low: two per-DOM checked-box idioms in the UI bundle

The key-session controller and the vault/backup controller each repeat the
same two-line "read checked checkboxes / set a list of checkboxes" idiom; a
shared helper in `ui/src/platform/html.ts` serves both.

## Workable chunks

1. `sshboss-platform::terminal::civil_from_days` becomes public and canonical;
   `sshboss-proto`'s listing re-exports it under its existing name, engine's
   offline OTP vault and test-support's HTTP/1 date helper call it.
2. `sshboss-proto::identity` gains the shared conditional-download flow; FTP
   and SFTP `download_if_match` call it.
3. `importers::simple_glob_matches` delegates to `filemask::matches_wildcard`
   (case-sensitive); the importer helper's body is deleted.
4. `filemask::format_permissions_10` reuses the 9-character formatter for its
   tail.
5. `ops.rs`'s template-name helpers delegate to `commander_logic`'s
   implementation; the tuple scanners are deleted.
6. `sshboss-proto::xml` becomes `pub` and re-exports `escape_text` as
   `xml_escape`; test-support's DAV and S3 servers adopt it.
7. One `xtask` `sha256_hex`/`sha256_hex_file` in the xtask module that already
   owns hash helpers; `ui_build.rs` and `cargo_resolution.rs` adopt it.
8. `session_store::escape_ini_value` is shared with the sync planner; the
   planner's unescaper stays local.
9. One fallible `collect_rs_files` in `shared_frontend.rs`; `translations.rs`
   calls it.
10. One lock-holding probe next to `ConfigDirectoryLock` in
    `sshboss-platform`; the three xtask smokes call it.
11. `tail_lines` moves to `xtask::smoke_support`; both smoke modules import it.
12. `portable_backup_document.rs` publishes the resolved-backup category list;
    `backup.rs` and `container_credentials.rs` use it.
13. `test-support`'s SFTP server imports the shared status-packet helper.
14. `tickedNames`/`setAllChecked` (or equivalent) in `ui/src/platform/html.ts`;
    key-session and vault/backup controllers adopt it.
15. Strict boolean token predicates in `sshboss-types`; engine and proto
    parsers delegate, keeping defaults and messages.
16. `is_ssh_scheme`/`is_ftp_scheme`/`is_webdav_scheme`/`is_desktop_scheme`
    move to `ProtocolScheme` inherent methods; engine re-exports/uses them.
17. Shared `RemoteSession` helpers for checksum-by-download, close,
    unsupported symlink, and observed host key.
18. Optional: one test-support server shutdown helper for the four identical
    `Drop` bodies.
19. This document updated with results.

## Deliberately left local

- `sshboss-proto`/`sshboss-engine`/`sshboss-service` "Not connected." guards
  and inline response-type shapes: 41 guards with differing wording and 96
  inline `success?: boolean` types; consolidating them would obscure each
  route's contract.
- Per-OS `platform::format_permissions` / `set_mode`: the fallback, Linux,
  Windows and Android implementations differ in behaviour by design.
- `platform::terminal` day conversion callers with different return shapes
  (`xtask`'s `build_stamp_from_epoch`, engine's `build.rs`, SigV4's
  `decompose_utc`) keep their own layout because they invert or reshape the
  result.
- The engine `unescape_*` functions implement different grammars; the sync
  planner's state unescaper is kept local as noted.
- `xml_log.rs`'s `xml_escape_*` and proto's `escape_text` escape different
  character sets (attributes vs text with numeric entities).
- `ui/web/index.html`'s inline `select-all`/`select-none` handlers and the
  page's queueDesktopFile/saveLocalDesktopFile remain page-owned.
- `ui/src`'s `host-deps.ts` helpers, `messages.ts` string maps and the four
  inline page-side wrappers remain deliberate ownership boundaries.
- `configDir`-style path joins in `xtask` smoke modules and the two
  uppercase-SHA256 helpers (`android_sdk.rs`, `windows_container_gui_smoke.rs`)
  are not clones of the lowercase helper.

## Results

All eighteen Rust chunks and the UI chunk (14) were implemented on this
branch; chunk 19's optional server-shutdown helper was implemented as well.

- `sshboss-platform::terminal::civil_from_days` is `pub`; `sshboss-proto`'s
  listing re-exports it, and engine's offline OTP vault and test-support's
  HTTP/1 helpers (`http1.rs`, and through it `ftp_server.rs`) call it. The
  engine's third copy was deleted.
- `sshboss-proto::identity::download_if_match` owns the stat/download/stat
  flow with `noun`/`conditional` parameters so each protocol's exact message
  wording is preserved; FTP and SFTP `download_if_match` delegate in one call.
- `sshboss-engine::importers` calls `filemask::matches_wildcard`; its
  `simple_glob_matches` was deleted. `filemask`'s byte-wise `glob_match` was
  left where it was (different contract).
- `format_permissions_9` is now in `sshboss-platform::terminal`; engine's
  `filemask` re-exports it and `format_permissions_10` / proto's
  `permissions_string` append it to their own file-type character.
- `ops.rs`'s `extract_custom_command_prompts`, `template_names_a_file` and
  `names_single_operand` delegate to `commander_logic`; `commander_logic` now
  exposes `custom_template_names_single_entry` and
  `custom_template_names_group_entry`, with `custom_template_names_file`
  defined as their disjunction (behaviour unchanged for every existing test).
- `sshboss-proto::xml` is `pub` and its `escape_text` is `pub`; test-support's
  `http1::xml_escape` re-exports it.
- `xtask::lib` owns `sha256_hex`/`sha256_hex_file`; `ui_build.rs`,
  `cargo_resolution.rs` and `android_smoke.rs` use them and their local copies
  are gone.
- `sync_planner` uses `session_store::escape_ini_value`; its own unescaper
  stays local as planned.
- `translations::rust_cli_paths` calls `shared_frontend::collect_rs_files`
  (the fallible version); the infallible copy was deleted.
- `sshboss_platform::config_lock_held` lives beside `ConfigDirectoryLock`; the
  three xtask smoke modules' probes call it.
- `tail_lines` lives in `xtask::smoke_support`; `desktop_smokes` and
  `live_kerberos_ci` import it.
- `portable_backup_document::CATEGORIES` is `pub`; `backup.rs` and
  `container_credentials.rs` alias their local `SUPPORTED` to it.
- `test-support`'s filesystem SFTP server imports the shared
  `sftp_status_packet`; its unused `SSH_FXP_STATUS` import was trimmed.
- `ui/src/platform/html.ts` exports `setCheckboxesChecked` and
  `checkedCheckboxData`; the key-session and vault/backup controllers use them,
  and `ui/tests/SharedUiHelpers.test.mjs` covers both against jsdom.
- `sshboss-types` gained `ProtocolScheme::{is_ssh,is_ftp,is_webdav}` and the
  boolean-token helpers `parse_strict_bool_token`, `parse_auto_bool_token`,
  `parse_raw_transfer_bool`, `parse_truthy_bool`, with unit tests pinning the
  token sets; engine's `parse_zero_one` / `parse_strict_toggle_ini` /
  raw-transfer closure, the `proxy_dns` stored-value check and
  `connect.rs`'s `remote_dns`, and proto's `parse_bool` call them, keeping
  their defaults and messages unchanged. Engine's scheme predicate functions
  now delegate to the `ProtocolScheme` methods; `transfer.rs` uses the
  `url_and_raw` functions instead of redefining them.
- `sshboss-proto::tunnel::close_ssh_and_jump` serves SCP/SFTP `close`;
  `ssh::SshConnection::observed_host_key` serves both `observed_host_key`
  impls; `proto::unsupported_symlink` serves FTP/WebDAV/S3.
- Optional chunk 19: `sshboss-test-support::shutdown_test_server` backs the
  four identical server `Drop` bodies (DAV, FTP, proxy, S3, SFTP — five files
  with the same two-line body).
- Optional chunk 18: `repo_hygiene::write_fixture_file` (test-only) backs the
  `Fixture::write` copies in `repo_hygiene.rs` and `wayland_compatibility.rs`.

## Verification

UI (Node 22, local `ui/node_modules`, bundle rebuilt with the three esbuild
invocations from `ui_build.rs`, the asset copy, catalog injection and
`assemble_dist_html` emulated as before):

- `npm --prefix ui run typecheck` — clean.
- `node --test ui/tests/*.test.mjs` — 223 tests, 223 pass.
- `node tests/ClientTest.cjs dist/index.html` — no script errors.
- `node tests/LocalizationTest.cjs dist/index.html` — 182 localization checks
  pass.

Rust (review-only; no Cargo/rustc in this environment):

- Every edited `.rs` file was parsed with tree-sitter-rust; all parse clean
  except `crates/sshboss-service/src/commander_logic.rs`, which has the same
  pre-existing grammar error in a byte-string literal at HEAD (`git show
  HEAD:crates/sshboss-service/src/commander_logic.rs` reports it too).
- Exhaustive grep confirms no remaining reference to any removed private
  helper (`simple_glob_matches`, `names_group_operand`, `escape_state_value`,
  `sha256_hex` copies in `ui_build`/`cargo_resolution`, `collect_rs_files`
  copy in `translations.rs`, `tail_lines` copies, lock-probe bodies, the
  duplicate `is_*_scheme` definitions in `transfer.rs`, the test-support
  SFTP status packet copy, and the local `xml_escape` body).
- Each new cross-crate use was checked against the dependency graph:
  `sshboss-types` has no new deps; proto/engine/test-support already depend on
  `sshboss-platform`; xtask already depends on `sha2`; `sshboss_types` is
  already a dependency of engine and proto.
- Workspace lints (`unused_imports`, `dead_code`, `unused_must_use`,
  `deprecated` denied): trimmed imports in the files that lost their only user
  (`sha2` in `ui_build.rs`/`cargo_resolution.rs`/`android_smoke.rs`,
  `close_jump` in `scp.rs`/`sftp.rs`, `SSH_FXP_STATUS` in
  `test-support/sftp_server.rs`, `OpenOptions`/`TryLockError` in
  `windows_container_gui_smoke.rs`), and every moved helper is re-exported or
  reached from an existing caller so none is dead.
- Run the workspace Rust test suite in CI or on a toolchain-equipped host
  before merging; the new `sshboss-types` unit tests
  (`scheme_family_predicates_match_the_documented_sets`,
  `boolean_token_predicates_keep_their_token_sets`) have not been executed
  here.

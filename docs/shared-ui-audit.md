# Shared UI ownership audit (in progress)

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
  `openTerminalInPage` and `bootTerminalWindow` definitions still present,
  the xtask inline-handler rule finding no unresolved handler names, no
  uncatalogued literal `t()`/`tn()` keys in `ui/src`, and no raw
  `fetch(`/`__TAURI_INTERNALS__` references in the new modules (the existing
  `platform/capabilities.ts` and `platform/native.ts` hits are inside comments,
  which the xtask boundary check strips). The real `cargo xtask` gates and Rust
  tests were not run because the toolchain is not installed in this
  environment.

## Remaining work

- `checksum-tools.ts`, `search-and-kud.ts` and `session-interchange.ts` still
  hold per-controller clipboard getters with injectable `clipboard` deps for
  tests; replacing them with the shared clipboard helper would remove the test
  seam, so they were left alone.
- A similarity scan of page functions against `ui/src` flagged short page
  wrappers whose call sequences also appear inside large controller factories
  (`closeTab`, `reconnectTab`, `clearFinished`, `retryTask`, `cancelTask`).
  Those are shared call patterns rather than duplicated logic and were not
  consolidated.
- Do not interpret this partial list of findings as a clean bill of health for
  other frontend helpers, page state, or the Rust service behind the UI.

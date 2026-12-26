# SSHBoss — deep audit of incomplete / needs-work features

Date: 2026-12-26 · Branch: `arena/400c2079-sshboss` (from `4ca6058`) ·
Method: docs (`docs/*.md`, `readme.md`) cross-checked against code surface —
service router (`crates/sshboss-service/src/router.rs`, ~167 `/api/` route
strings), protocols (`crates/sshboss-proto/`), script engine
(`crates/sshboss-engine/src/script.rs`, ~67 commands), capability gating
(`ui/src/platform/capabilities.ts` + `crates/sshboss-tauri/src/lib.rs`),
CI/xtask (`.github/workflows/`, 7 workflows; `crates/sshboss-xtask/`), and
UI dead-option tracing. No code was changed for this audit.

**Headline:** there are **zero** `TODO/FIXME/XXX/HACK` markers in
`crates/` + `ui/src/` and no production `todo!`/`unimplemented!`. That does
not mean nothing is incomplete — incompleteness here is encoded as
*fail-closed refusals, hard caps, "experimental" labels, unverified paths,
and UI options that are saved/parsed but never applied*. The readme's own
verdict stands: *"not ready for production transfers"*
(`readme.md`, `docs/transfers.md:3-5`).

Test surface for scale: 1,264 Rust `#[test]`/`#[tokio::test]`, 263 UI
`test(`/`it(` across 27 files in `ui/tests/`, live tests in
`crates/*/tests/` (`sftp_live_cases.rs`, `ftp_and_ftps.rs`,
`webdav_and_s3.rs`, `live_rdp.rs`, `live_x2go.rs`, `live_kerberos.rs`).

---

## P0 — Data-safety / production blockers (transfers)

Source: `docs/transfers.md`, `readme.md`, `crates/sshboss-engine/src/transfer.rs`,
`crates/sshboss-service/src/{queue,sync_and_transfer_ops,interchange}.rs`.

1. **Transfers are not transactional.** A failed/cancelled op can leave
   partial files, partial trees, temp objects, or duplicates. Pre-write
   checks are not atomic with the write/delete.
2. **Partial uploads are left behind.** FTP/SFTP partial uploads are left for
   manual inspection; SSHBoss "cannot prove" they are complete
   (`docs/transfers.md:33`). Best-effort FTP/SFTP resume can **corrupt** the
   file if the source changed underneath it (`:52`).
3. **GUI resume is refused** for WebDAV/S3/FTP/SFTP/Android; verified resume
   exists only as copy-check-continue in a private dir in narrow cases, and
   the script engine's `-resume` + `sftpriskypublish` for acknowledged staged
   SFTP uploads (`:48-55`).
4. **Editor save-over-original is refused** except WebDAV/S3 with strong
   `If-Match` ETag. For SFTP/SCP/FTP the check+rename is non-atomic
   (`:111`). Editor also refuses symlinks and binary/NUL files, and reads
   only up to **16 MiB** (`crates/sshboss-engine/src/editor.rs:51`).
5. **Moves are copy-through-this-computer, then delete** — not atomic,
   across servers/protocols. Cross-panel remote **directory** moves are
   files-only: `ui/src/app.ts:2698` toasts *"Cross-panel move currently
   supports files only"*; moves hardcode `resume:false` (`app.ts:2715`,
   comment: *"Safe resumption is not implemented for moves"*) and local
   moves require a brand-new destination on the same filesystem. Remote
   directory move is refused except WebDAV/SFTP single-session rename to a
   non-existent path (`docs/transfers.md:62-67`). WebDAV/S3 source deletion
   requires the ETag to still match; SFTP/SCP/FTP compare only size+mtime
   (`:72-73`) — a same-size/same-time replacement is invisible.
6. **Symlinks are refused almost everywhere** as a safety policy:
   *"Refusing to transfer a local/remote symlink"*, *"Refusing to overwrite
   a symlink or non-file"*, *"Refusing to edit a symbolic link"*
   (`transfer.rs:1996,2031`, `scp.rs:1494`, `interchange.rs:185-187`,
   `queue.rs:534,1680`, `desktop_and_terminal.rs:1211`). This is deliberate
   and fail-closed, but it is a real functional gap vs. FileZilla/WinSCP-style
   clients (no follow/recreate/broken-link handling choice).
7. **Sync fragilities:** a missing timestamp is "unknown" and falls back to
   size/name compare; same-size+time edits are missed (`transfers.md:94-99`);
   unsafe/reserved/aliased names in listings are refused (`:99`); a failed
   recursive remote delete leaves a partial tree (`:103`).
8. **Docs/code mismatch on upload recovery.** `docs/transfers.md:161-164`
   says the encrypted S3 ≤16 MiB recovery record exists but *"no public
   route creates them"* and there is no GUI resume. In code, list/reconcile/
   retire routes **do** exist (`router.rs:547-549`, `ui/src/app.ts:3056,
   3090`) and `upload_recovery::create(...)` **is** called from
   `crates/sshboss-service/src/sync_and_transfer_ops.rs:933`. Either the doc
   is stale or that call is unreachable from the GUI — reconcile and fix one
   side. Scope remains narrow regardless: S3 only, ≤16 MiB.
9. **Android SAF writes are lossy:** opening a granted-folder file for write
   creates an empty file first; if the write then fails, both versions can
   be lost (see P1 Android). Cross-panel move into/out of SAF folders is
   refused outright (`app.ts:2690`).

## P1 — Advertised but not delivered (claims vs. reality)

1. **GitHub repository description over-claims platforms.** It says *"for
   Linux/Windows/Android/MacOS/IOS …"*. Reality: `readme.md` says
   Linux/Windows/Android only; `crates/sshboss-tauri/tauri.conf.json`
   bundles `app/deb/appimage/nsis` with **no DMG/MSI/iOS target and no
   macOS/iOS CI**; `target_os="macos"` appears only as small cfgs in
   `gui_os.rs`/`nx_backends.rs`/`rdp_backends.rs`. Fix the description or
   implement the platforms — currently this is the single most visible
   credibility gap.
   - **Resolved 2026-12-26 (managed-runtime claim):** the description
     also formerly advertised a managed-code automation assembly. Verified: no code, options,
     dependencies, locales, or GitHub topics for it exist anywhere in the
     repo (the only "assembly" code is Mosh fragment reassembly in
     `crates/sshboss-proto/src/mosh.rs`; the only `.dll` references are
     Windows SSPI `secur32.dll`/`rundll32` in `gssapi_sys.rs`/`gui_os.rs`,
     both unrelated and kept). Replacement description text (337 chars)
     ends *"…user-friendly interface and a built-in script engine."*
     Applying it via `gh repo edit` returned **403** (the Arena GitHub
     integration lacks repo-admin scope), so it must be applied manually:
     repo page → ⚙ About → edit description, or
     `gh repo edit unsubstantiation/SSHBoss --description "…"`.
     The MacOS/IOS wording above is still in the live description,
     pending a separate decision.
2. **Tauri updater is a stub:** `"updater": {"pubkey": "", "endpoints": []}`
   (`tauri.conf.json:48-51`). No auto-update path exists; combined with
   #4 below, users have no upgrade story.
3. **RDP/X2Go saved options are parsed, validated, saved — then ignored.**
   Verified by tracing `DesktopOptions`
   (`crates/sshboss-proto/src/remote_desktop.rs:19-105`):
   - Site Manager saves `rdp_color_depth`, `rdp_fullscreen`,
     `rdp_compression` (+ domain/security/width/height/drives)
     (`ui/src/components/site-manager.ts:786-949`); `tabs.rs:610-623,853`
     validates them; `DesktopOptions::from_raw_fields` parses them.
   - But the only non-test read of `desktop_opts.*` in the engine is
     `domain` (`connect.rs:878`). `rdp_routes.rs:141-150` consumes only
     clipboard/audio/drives from `site_opts`; `desktop_config()`
     (`rdp_connector.rs:244`) hardcodes `compression_type: None`;
     color_depth/fullscreen are never read anywhere. Width/height come
     from the per-open dialog (UI pre-fills from saved values,
     `remote-desktop-ui.ts:865`, but the backend never reads the saved
     fields); `rdp_security` only pre-selects TLS-only.
   - X2Go `x2go_link`/`x2go_pack` are parsed (`remote_desktop.rs:89-90`)
     and never applied to session start.
   - The UI itself admits this: `ui/web/index.html:1594` notes other saved
     RDP options are *"not yet applied"*.
   **Fix:** either wire color_depth/fullscreen/compression/link/pack
   through `desktop_config`/X2Go start, or remove/disable the controls so
   users aren't configuring no-ops.
   - **Resolved 2026-12-26:** all saved RDP options are now applied —
     security resolution (`resolve_rdp_tls_only`, with explicit `rdp`/`ext`
     refusals instead of silent downgrade), bitmap color depth and RDP 6.1
     compression via `apply_desktop_options`, fullscreen requested on the
     first frame, and backend body→site fallbacks for size/domain. X2Go
     link/pack are new `X2GoLink`/`X2GoPack` enums plumbed through
     `start_command_for`/`resume_command` for both backends, desktop
     session types gained KDE/GNOME, and `x2go_command` runs through
     `x2goruncommand` after single-token validation. Site Manager gained
     the missing controls (audio mode, clipboard, microphone, drive
     mappings, X2Go link/pack) and lost the unsupported 8-bit choice
     (saved `8` is refused at negotiation with a clear error).
4. **No release publishing.** `docs/build-and-release.md`: *"No workflow
   creates a GitHub release"* (artifacts on `master` runs only — verified:
   no `gh release`/release-action in `.github/workflows/`); the `.deb`
   *"exists only for testing and is not published"* because installed in
   `/usr/bin` it cannot create its vault as an ordinary user; portable
   Linux needs a writable, trusted folder + glibc ≥2.36 + WebKitGTK libs.
   Builds are **not reproducible**, and the build-date version (Alaska
   UTC−9) **collides for same-hour builds** (`YY-MM-DD-HH`).
5. **Localization is partial despite full key parity.** en/de/es/fr each
   have 2,003 keys, but 121 de (6.0%), 116 es (5.8%), 115 fr (5.7%) values
   are still identical to English. Checks *"do not judge the translation,
   or find every message built at run time"* (`docs/localization.md`);
   only singular/plural forms are supported; server prompts/logs/errors
   are never translated. Adding a language also requires registering it
   in `crates/sshboss-i18n/src/lib.rs`.

## P1 — Experimental viewers (remote desktop)

Source: `docs/remote-desktop.md`. Both viewers are labelled experimental.

- **RDP:** capped at 2,097,152 pixels; no multitransport/UDP, no RemoteApp,
  **standard RDP security (non-TLS/non-NLA) refused**, direct RDP through a
  proxy refused (proxy-to-SSH-jump works); desktop size is fixed at open
  and *"does not change later"* (dynamic resize is only "attempted" via
  EGFX). Tested only against **xrdp in CI** — not Windows RDP servers, not
  the complete viewer against a real server, not physical Android.
  Dead saved options: see P1.3.
- **X2Go:** KDrive frames **not tested against a real server** (CI starts
  sessions/input/suspend/resume/end on Ubuntu 24.04 *"without drawing the
  frames"*); NX backend needs an external `nxproxy` binary **and** a local
  X server via `DISPLAY`, and SSHBoss forwards **no input/clipboard** for
  NX (it lives inside nxproxy's window); **no sound or folder sharing on
  either backend**; KDrive wire covers server versions 7 and 8 only;
  closing the viewer ends the session (must Suspend); state after SSH loss
  is unknown; an abandoned viewer lingers 60 s; a 1-pixel update with no
  identifier is (mis)used as an input-processed ack.
- **Mosh:** clean-room Mosh v2 (`crates/sshboss-proto/src/mosh.rs`,
  `MOSH_PROTOCOL_VERSION=2`) with SSH bootstrap and a multi-distro
  installer — implemented, but it inherits the same "verify against real
 -world servers" caveat class; not covered by the RDP/X2Go CI jobs.

## P1 — Android

Source: `docs/android.md`, `.github/workflows/android-build.yml`.

- CI **builds and signs the APK and probes the binary, but does not run on
  an emulator or device in the workflow** (docs state this explicitly).
  An emulator harness exists in xtask (`android-emulator-ci`,
  `android-emulator-smoke`, fingerprint/biometric enrolment commands in
  `crates/sshboss-xtask/src/main.rs:30-45,385-453`) but is not wired into
  `android-build.yml` — wire it or document why it can't run in CI.
  Physical devices, share providers: **unverified**.
- Background transfers may not finish (OS kills background work; a
  suspended WebView also delays auto-reconnect, `docs/connections.md:86`).
- SAF write = empty-file-then-write (loss risk, P0.9). Share-to-SSHBoss is
  capped at **100 items / 512 MiB**, all-or-nothing, and staged files can
  be withdrawn by Android/the provider before confirmation; post-crash
  arrival must be checked manually.
- Biometric unlock needs Android 9+ (11+ for strong biometrics) and is
  off by default; this is the *only* platform with a hardware-bound
  guarantee (see Security).

## P1/P2 — Protocol & connection limits

Sources: `docs/connections.md`, `docs/security.md`,
`vendor/russh/GSSAPI-KEX.md`, `crates/sshboss-proto/src/{s3,ftp,ssh,scp}.rs`.

- **Kerberos:** Linux (GSSAPI) + Windows (SSPI) only, **refused on
  Android**. Via vendored russh 0.66.1 (RFC 4462): `gss-gex-*`
  group-exchange GSS methods and the `gssapi-keyex` *auth* method are
  **not implemented** (keyex only); SSHBoss never prompts for a Kerberos
  password and never renews tickets. Tested only vs. an **isolated Linux
  KDC** — not Active Directory, production KDCs, or cross-realm trusts.
  `LogicalHostName` mismatch produces no warning.
- **OpenSSH import:** follows `ProxyJump` chains/includes, but *Wildcard
  and `Match` are not applied* (whole import refused if one sets a proxy);
  proxy-command hops, cycles, ambiguous aliases, and uploaded configs
  naming key files are rejected (`docs/connections.md:53-58`).
- **Alt-address fallback** works only for direct SSH/SFTP/SCP/FTP — not
  WebDAV, S3, proxies, or tunnels — and never after host-key/TLS/auth/
  proxy errors or ambiguous timeouts. It reuses the same credentials, so
  the alt host must be trusted equally.
- **Auto-reconnect** only works while the app is running; WebDAV/S3 hold
  no connection so loss is undetectable.
- **`ssh://` scheme is SCP under the hood:** `ProtocolScheme::Ssh` and
  `::Scp` both construct `ScpSession` (`connect.rs:678`). Works, but the
  naming invites wrong assumptions about SFTP features.
- **S3:** multipart (16 MiB threshold, 5 TiB max) and version
  listing/restore/delete UI exist (`ui/src/components/s3-dav-tools.ts`),
  but session tokens are **not tested against a live token service**,
  expiry is recorded manually, renewal is manual paste-in (no refresh),
  and a no-expiry token is used until the provider 403s. Folder creation
  is a zero-byte `folder/` object that reserves nothing. Conditional PUT
  is refused without a strong ETag. **No real S3 provider verified.**
- **FTP:** MLSD/STOU/passive/active, explicit+implicit TLS are present;
  remaining needs are the P0 resume/partial-upload behaviours.
- **WebDAV:** exclusive creation via locked temp name needs a strong
  ETag, else refused (by design, but a hard gate on weak-ETag servers).

## P2 — Security: sound design, unverified claims

Source: `docs/security.md`, `docs/vault-and-backup.md`. Treat
`docs/security.md`'s own "Not verified" list as the audit gap:

- **No independent review** of credential handling, delegation, or log
  redaction. Vault is Argon2id (64 MiB, 3 passes, 1 lane) + AES-256-GCM,
  16 MiB plaintext cap — reasonable, but unreviewed; and **changing the
  vault password only re-wraps the same key**, so a leaked vault key stays
  valid until every stored secret is rotated; old backups still open with
  the old password.
- **Desktop biometric unlock is an app gate, not hardware-bound:** Linux
  stores an owner-readable wrapping key (`biometric-vault-v1.key`) beside
  the envelope — any same-user process can bypass the fprintd prompt;
  Windows uses user-scope DPAPI (same-user malware can call it). Correctly
  documented, but users will over-trust the fingerprint prompt.
- **CSP allows inline script** (`tauri.conf.json`), so the XSS boundary
  relies on always rendering server text as plain text — a discipline
  property, not an enforced one.
- Automation channel (`docs/automation-channel.md`): loopback + token
  file, but any same-user process can read it; `--automation-request`
  with a vault password puts it on the command line (documented).
- Staged key files survive a crash until next unlock; action logs are
  sensitive despite redaction intent; user account = trust boundary
  (explicitly cannot resist same-user malware/admin).

## P2 — Hard caps & product limits (by design, but needs product decisions)

- Editor/external-edit plaintext: **16 MiB**; portable backup document:
  16 MiB; vault/container plaintext: 16 MiB (`editor.rs:51`,
  `portable_backup_document.rs:20`, `container_cipher.rs:31`).
- Server monitor (Linux/SSH only, polls only while app runs): keeps last
  **1 hour** of samples in memory, persists last **15 min**; custom
  metrics capped at **8 per server**, output ≤ **64 KiB**, each is an
  arbitrary remote shell command per poll; GPU bar assumes 100 °C when no
  limit is reported.
- RDP desktop: ≤ 2,097,152 px, ≤ 2 simultaneous viewers
  (`rdp_routes.rs` `MAX_RDP_VIEWERS`), ≤ 2 redirects.
- Explorer surface: `ui/explorer-commands.json` exposes only 4 shell
  commands (Open Terminal, Edit Remote, Checksum, Change Permissions);
  script engine itself is broad (~67 commands incl. `keepuptodate`,
  `sync`, `backup`, `presets`) but GUI parity for some engine features
  (upload recovery) is unclear — see P0.8.
- Capability gating is fail-closed and contract-pinned
  (`fixtures/api/host-capabilities-contract.json`, 15 flags
  incl. `safTrees`, `gssapiKex`, `nx3`, `biometrics`) — solid; the gap is
  that disabled capabilities surface as missing features on Android
  (no Kerberos, no NX3 without a local nxproxy, etc.).

## P2 — Testing / verification gaps (summary of "not tested" inventory)

- Third-party servers (most): **unverified** — CI uses local SFTP/WebDAV/
  FTP/FTPS/S3 test servers. No real S3 provider, no Windows RDP server,
  no AD/production KDC, no cross-realm, no physical Android device.
- Complete RDP and KDrive viewers vs. real servers: **not tested**
  (frames not drawn in CI). `docs/transfers.md` itself lists the test
  obligations for any new resume/move route (§"These hold for any new
  resume or move route", incl. *"Test Android changes on a physical
  device"*) — none of that evidence exists yet.
- i18n checks can't judge translation quality or runtime-built strings.
- GitHub: no open issues/PRs at audit time; single squashed history
  (`4ca6058`) — i.e. no public tracker signal to triage against.

## Recommended fix order

1. **Truth-in-advertising (cheap, high value):** fix the GitHub
   description's MacOS/IOS wording (drop it or scope it as roadmap; the
   managed-runtime claim was already removed 2026-12-26 — see P1.1 note); reconcile
   `docs/transfers.md:161-164` with the actual upload-recovery wiring.
2. ~~**Kill dead UI:** wire RDP color_depth/fullscreen/compression and
   X2Go link/pack through, or remove the controls from Site Manager.~~
   Done 2026-12-26 — see the P1.3 resolution note. Remaining in this area:
   multitransport/RemoteApp and standard RDP security stay explicitly
   refused for transport-security reasons, not silently ignored.
3. **Shipping story:** add a release workflow (signed artifacts +
   checksums), publish or fix the `.deb` vault-location problem, and
   either configure the Tauri updater (pubkey/endpoints) or remove the
   stub. Fix same-hour version collisions (add minutes/git sha).
4. **Transfer safety roadmap** (the P0s): staged/publish-atomic writes on
   SFTP/FTP editor saves; verified GUI resume for FTP/SFTP at minimum;
   cross-panel directory moves and resumable moves; a deliberate symlink
   policy (follow/recreate/refuse per-transfer choice) instead of a
   blanket refusal. Each new resume/move route must meet the five rules
   already written in `docs/transfers.md:148-157`.
5. **Verification sprints:** Windows RDP (Hyper-V/xrdp is not enough),
   AD KDC + cross-realm Kerberos, one real S3 provider incl. session
   tokens, physical Android (SAF write-loss + share withdrawal +
   background transfer), and an independent security review of vault/
   delegation/log redaction before any "production" claim.
6. **i18n completion:** translate the ~6% identical strings in de/es/fr
   and add a runtime-message extraction check if feasible.

## What is *not* incomplete (so it isn't "fixed" by mistake)

Host-key TOFU with changed-key refusal, fail-closed jump/proxy/Kerberos
handling, capability gating (fail-closed on unknown/malformed host
profiles), conditional writes on WebDAV/S3, S3 multipart + version tools,
FTP MLSD/STOU, search + Keep-Remote-Directory-Up-To-Date, the ~67-command
script engine, contract fixtures under `fixtures/` pinning API/host-
capability parity, and the general refusal-over-corruption philosophy —
these are implemented and tested. The gaps above are about scope,
verification, shipping, and a handful of genuinely dead options — not
about missing foundations.

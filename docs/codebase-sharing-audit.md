# Codebase sharing audit

Date: 2026-12-15
Baseline: `cd7eaaaae74f93ff04f8bc5ee051aa3f8960bbd5` (the `master` commit this branch was created from)
Branch: `arena/69efc51d-sshboss`

## Scope and method

This pass reviewed duplicated and shareable logic across:

- the Rust engine, service, protocol, crypto, platform, and Tauri crates;
- `sshboss-xtask` and `sshboss-test-support`;
- the TypeScript bundle and its Rust/JSON boundary;
- the Kotlin Android plugin and the Rust Android bridge; and
- the per-OS filesystem primitives.

It builds on the already-recorded fixes in `docs/shared-ui-audit.md`; those are not
re-reported as open findings unless the current source still has a separate
problem. No production source was changed in this pass.

### History is not usable as a duplication signal here

`git log --oneline -20` contains one grafted root commit:

```text
cd7eaaa Merge pull request #286 from unsubstantiation/arena/270ac92a-sshboss
```

`git rev-list --count HEAD` is `1`. There is therefore no meaningful local
extraction history, commit chronology, or blame trail to distinguish a copy from
the original. Findings below come from the current tree, not from commit
history.

### Detector runs

Three independent views were used as leads, followed by source review:

1. `jscpd@5.4.3`, `--min-lines 5 --min-tokens 50`:
   - Rust crate-source scan (excluding `target`, `tests` directories,
     `saf_tests.rs`, and `*_tests.rs`; inline `#[cfg(test)]` modules and
     `sshboss-test-support` remain included): 713 clone reports covering 6,762
     of 155,136 lines (4.36%). Kotlin reported no clone. These numbers count
     overlapping token ranges, not 713 independent defects.
   - `ui/src` + `ui/web`: 29 TypeScript clone reports covering 257 of 20,801
     lines (1.24%).
2. A tree-sitter function-body scan over `crates/**/*.rs` and `ui/src/**/*.ts`.
   It normalized identifiers and literals, then compared exact token sequences
   and 6-token shingles. It examined 5,238 functions with at least 35 normalized
   tokens, found 74 exact clone groups and 638 near-clone pairs. Filtering to
   non-test files and cross-file groups left 20 exact groups of at least five
   lines and 116 cross-file near-clone candidates for manual review.
3. Targeted searches for repeated names, validators, traits, URI/XML/key
   helpers, and protocol-specific implementations. The detector normalized
   string literals, so many reported clones were false positives (for example
   different format strings inside the same control flow). Every finding below
   was read in context.

The raw reports are temporary analysis artifacts, not source deliverables. The
function scanner's useful signal was much smaller than `jscpd`'s raw count.

## Executive summary

The strongest remaining sharing candidates are not broad architectural merges.
They are a small number of copied algorithms and contract definitions:

| Priority | Candidate | Why it matters |
| --- | --- | --- |
| P1 | `sync_planner`'s two one-way checksum/compare functions | 53-line exact clone in security-sensitive change detection |
| P1 | S3 multipart-copy and ListObjectsV2 pagination loops | Large repeated protocol flows in one implementation |
| P1 | Filemask semantics across Rust and TypeScript | The same mask already has different case, `*.*`, and token semantics |
| P2 | SAF URI construction and strict filename validation | The same path rule is reimplemented across platform, engine, and service |
| P2 | Argon2id/AES-GCM primitives in three formats | Formats must stay separate, but KDF/AEAD mechanics need not be copied |
| P2 | Rust/TypeScript contract types | Hand-maintained mirrors already disagree about fields |
| P2 | Android/Linux Unix filesystem primitives | Exact security-sensitive duplicates; both modules compile on a Linux host |
| P2 | Test-support server scaffolding and xtask process/file helpers | Repeated harness machinery obscures the protocol behavior being tested |
| P3 | PPK key-component parsing for OpenSSH and PKCS#8 output | One validated parse can feed both serializers |
| P3 | Android raw-channel DTOs, small UI clones, URI/ETag helpers | Local cleanup with little or no behavior change |

The following sections give exact paths and distinguish these from intentional
platform or protocol separation.

## Findings

### P1: `one_way_differs` and `one_way_differs_upload` are one algorithm

**Paths**

- `crates/sshboss-engine/src/sync_planner.rs:938-990` (`one_way_differs`)
- `crates/sshboss-engine/src/sync_planner.rs:992-1044` (`one_way_differs_upload`)

The exact-function scan reports these two 53-line bodies as identical. Reading
them confirms that the time comparison, size comparison, SAF/native byte read,
64 MiB SAF guard, SHA-256 comparison, and error paths are copies. The only real
variation is the direction: which `TreeEntry` supplies the source timestamp and
whether the reason says `remote is newer` or `local is newer`; the argument order
also differs.

This is not intentional directional separation: both functions are called by
the same planner and the checksum branch is direction-independent. A future fix
to checksum handling or SAF bounds could otherwise be applied to only one
synchronization direction.

**Recommendation:** extract one direction-parameterized implementation, for
example a small `OneWaySource { Local, Remote }` or separate source/destination
`TreeEntry` arguments plus `source_label`. Keep both public call sites and every
existing message if tests or UI text depend on them. Unit-test both directions
against the same checksum, missing-timestamp, and over-cap SAF cases.

### P1: S3 repeats multipart-copy and listing-pagination flows

**Paths**

- `crates/sshboss-proto/src/s3.rs:1270-1415` (`restore_version`)
- `crates/sshboss-proto/src/s3.rs:2174-2324` (`copy_file`)
- `crates/sshboss-proto/src/s3.rs:1694-1767`
  (`list_all_keys_with_prefix`)
- `crates/sshboss-proto/src/s3.rs:1863-2008` (`list_dir`)

The near-clone scan scores `restore_version` against `copy_file` at 0.935. Both
contain the same multipart decision, part-size calculation, `UploadPartCopy`
loop, ETag extraction, completion XML construction, and abort handling. The
`jscpd` run also isolates 23-line and 36-line copies inside those bodies. The
large-copy path must remain the same for version restore and ordinary copy;
only the source selection and callers differ.

The two listing paths independently implement ListObjectsV2 continuation-token
paging, `IsTruncated`/`NextContinuationToken` extraction, repeated-token
refusal, and `Contents` parsing. `list_dir` additionally builds `CommonPrefixes`
and `FileEntry` values, while `list_all_keys_with_prefix` collects keys. That
aggregation difference belongs above a shared paging/parsing layer.

A smaller local copy exists in `confirm_multipart_response` and
`confirm_multipart_initiation` (`s3.rs:79-120`): both define the same
`field` closure for a uniquely present, childless XML element.

**Recommendation:** extract an S3-private multipart-copy helper (source bucket,
key, copy-source header, destination, size) and a page iterator/parser for
ListObjectsV2. Keep bucket-specific error messages at the call boundary. A tiny
`xml_child_text(root, name)` helper covers the two multipart confirmation
functions. These are within one protocol implementation, so this is a safer
extraction than merging S3 with WebDAV.

### P1: filemask/wildcard logic has three implementations and observable semantic drift

**Paths**

- `ui/src/platform/masks.ts:8-42` — browser pane filtering and mask selection
- `crates/sshboss-engine/src/lib.rs:61-127` — `filemask_matches` and byte-wise
  `glob_match`
- `crates/sshboss-engine/src/filemask.rs:13-81`, `:127-263` — the authoritative
  `FileMask` parser and matcher
- `crates/sshboss-service/src/remote_ops.rs:431-440` — uses
  `filemask_matches(..., false)` before queueing remote copies
- `ui/web/index.html:3500` and `:4492-4511` — the UI filter/selection call
  sites
- `crates/sshboss-service/src/sync_and_transfer_ops.rs:50-56` — actual transfer
  setup uses `FileMask::parse`

These are not simply two copies of one function. They implement different
contracts:

| Behavior | UI `matchesWildcardMask` | Engine `filemask_matches` | Engine `FileMask` |
| --- | --- | --- | --- |
| Case | always case-insensitive | caller-selected; service passes false | case-sensitive `matches_wildcard` |
| `*.*` | special-cased to match every name (`ui/tests/SharedUiHelpers.test.mjs:440`) | special-cased to match every name | ordinary glob: requires a dot |
| Include/exclude tokens | comma or semicolon | semicolon only | comma or semicolon |
| `?` | JavaScript RegExp UTF-16 code unit | byte in the byte-wise matcher | Unicode scalar in the general path |
| Empty mask | helper returns false | helper returns true | parses to empty include/exclude sets and accepts names |
| Size/date/path criteria | not supported | not supported | supported |

The first two differences are user-visible. `*.LOG` can pass the UI/service
precheck case-insensitively while the actual `FileMask` transfer matcher treats
it as case-sensitive; `*.*` can select extensionless names in the pane while the
transfer mask does not. The simple helper and `FileMask` also disagree on
non-ASCII `?`, which Rust explicitly tests in `filemask.rs`.

The UI helper is intentionally a lightweight pane filter, so moving it behind an
async service call would be wrong. The bug risk is the lack of a stated shared
contract, not the existence of a UI-side subset.

**Recommendation:** make `FileMask` the authoritative syntax/semantics document,
then either align the simple UI/service helper for the subset it advertises or
document the differences in the UI. Add a shared conformance table (case,
`*.*`, `?`, comma/semicolon, `|`, trailing `/`, empty masks) exercised from both
TypeScript and Rust. Do not merge the host/preset byte matcher
`glob_match` blindly: the earlier audit correctly identified it as a distinct
ASCII host-rule contract.

### P2: SAF URI construction is copied across platform, engine, and service

**Paths**

- `crates/sshboss-platform/src/android_host.rs:866-872`
  (`append_saf_child_uri`)
- `crates/sshboss-engine/src/transfer.rs:1946-1956` (`join_saf_child`)
- `crates/sshboss-service/src/lib.rs:1002-1008` (`resolve_contained`)
- `crates/sshboss-service/src/queue/local_copy.rs:587-599` (`join_fs_child`)
- `crates/sshboss-service/src/ops.rs:1004-1008`
- `crates/sshboss-service/src/local_and_drop_ops.rs:717-720`

All construct the same `"{parent}/document/{encode_saf_segment(name)}"` URI.
The platform function is already public and has the required semantics; the
engine and service copies are not compensating for different provider behavior.
`join_saf_rel` in `sync_planner.rs:440-448` is a useful higher-level wrapper over
the engine helper, not another policy.

The reverse operation is already better shared: `SafDocumentPath::parent_uri`,
`leaf_name`, and the service's `saf_split_uri` use the structured parser.

**Recommendation:** expose one platform-level `append_saf_child_uri` (or a
short name in the platform root) and have the engine and service call it. Keep
the validation that each caller performs before joining; URI construction and
name policy are separate decisions.

### P2: filename validation has a shareable strict family and several intentional variants

**Shareable strict copies**

- `crates/sshboss-engine/src/transfer.rs:1939-1944` (`safe_tree_name`)
- `crates/sshboss-service/src/remote_ops.rs:20-23`, `:72-75`, `:437`,
  `:549-552` — the same inline predicate, with endpoint-specific error text
- `crates/sshboss-engine/src/sync_planner.rs:594-597` — wraps `safe_tree_name`
  plus the Windows support check

These reject empty/dot names, slash, backslash, colon, and controls. The inline
service predicates are copies of `safe_tree_name`'s rule (the `Path` component
check in `safe_tree_name` is redundant once those characters and dot segments
are rejected). They can call the engine function and map its error to their
existing response text.

**Similar-looking but intentionally different**

- `crates/sshboss-service/src/ops.rs:31-41` (`validate_leaf_name`) trims and
  returns the normalized name, rejects NUL but permits colon and most controls.
  Its callers may rely on that normalization; replacing it with
  `safe_tree_name` would change behavior.
- `crates/sshboss-service/src/ops.rs:174-177`
  (`safe_search_entry_name`) and the remote-delete check in
  `crates/sshboss-service/src/queue/local_copy.rs:1236-1243` reject separators
  and controls without rejecting colon. These operations address remote paths,
  not a local destination, and can share a separate "remote listing component"
  predicate if desired.
- `crates/sshboss-platform/src/android_host.rs:874-886`
  (`validate_saf_leaf_name`) deliberately permits `:` and `\`, which are legal
  in Android display names, while rejecting `/` and controls.
- `crates/sshboss-platform/src/android_host.rs:499-523`
  (`validate_export_names`) additionally enforces 1–32 distinct names for a
  share batch.
- `crates/sshboss-proto/src/scp.rs:69-85`
  (`validate_scp_received_name`) is a protocol/CVE boundary with its own error
  and byte checks.

**Recommendation:** consolidate only within those policy families. In
particular, use `safe_tree_name` from the strict service sites and keep the
trimming GUI validator, remote-delete validator, SAF validator, export-count
validator, and SCP validator separate. A comment on each family is as important
as the extraction: a universal `valid_filename` would be a security bug.

### P2: three Argon2id/AES-GCM implementations should share primitives, not formats

**Paths**

- `crates/sshboss-platform/src/container_cipher.rs:27-38`, `:40-58`, `:69-110`
  — application-container envelope `SSHBDAT1`
- `crates/sshboss-platform/src/password_vault.rs:219-259` — master-key wrap
  `SSHBVLT1`; `:184-211` — data-blob envelope `SSHBBLB1`
- `crates/sshboss-engine/src/portable_backup_envelope.rs:32-40`, `:43-82` —
  portable-backup envelope

All three derive a 32-byte key with Argon2id `64 KiB`, three iterations,
one lane, and version 0x13, then use AES-256-GCM with a 12-byte nonce and a
16-byte tag. The duplicate parameters are literal in `container_cipher.rs` and
`portable_backup_envelope.rs`; `password_vault.rs` names them as constants. The
KDF similarity is real (the near scan reports `portable_backup_envelope::key`
against `password_vault::derive_wrapping_key`).

The formats themselves must remain distinct:

- the container authenticates a `magic || salt || nonce` header and supports a
  retained `UnlockedKey`;
- the password vault has separate master-wrap and data-blob envelopes and an
  optional Android Keystore outer wrapper;
- the portable backup authenticates a build-name header and supports
  cross-version imports.

**Recommendation:** put a tiny, audited primitive layer in `sshboss-crypto`
(for example `argon2id_key_32(password, salt, params)` and a nonce-explicit
`aes256gcm_seal/open`). `sshboss-platform` can depend on `sshboss-crypto`
without a cycle; the engine already depends on both. Keep envelope parsing,
AAD choice, size limits, nonce generation, and error wording in the three
callers. Do not turn this into a generic "vault format" abstraction.

### P2: the Rust/TypeScript type boundary is manually mirrored and already drifting

**Paths**

- `crates/sshboss-types/src/lib.rs:158-212`, `:288-369`, `:397-429`
- `crates/sshboss-types/src/api.rs:241-278` (`ServiceStatusResponse`)
- `crates/sshboss-service/src/tabs.rs:83-116` (actual tab JSON)
- `ui/src/types/api.ts:17-92`, `:205-241`
- `ui/src/components/transfer-and-preferences.ts:56-77`
  (`StoredPreferencesShape`)
- `ui/src/platform/native.ts:26-31` (`SafRootEntry`)

Concrete mismatches:

- Rust `UserPreferences` has `preset`, `preset_overrides`, `xml_log_enabled`,
  `xml_log_path`, and `custom_install_scripts`; the TypeScript `UserPreferences`
  omits all five. `StoredPreferencesShape` repeats the complete field set (plus
  an index signature), so the UI has two preference types instead of one
  correct one.
- Rust `TabSummary` has no `is_local`, `is_desktop`, `can_install_ssh_key`,
  `protocol`, `other_local_dir`, or `site`, while `TabRuntime::describe`
  emits all of them. The TypeScript `TabSummary` knows only `is_desktop` and
  `protocol`, both optional. The Rust type is currently used only by tests, so
  it is not constraining the production JSON at all.
- TypeScript `StatusResponse` has six fields while
  `ServiceStatusResponse` has sixteen. Most endpoints still return untyped
  `serde_json::Value`, so the compiler cannot catch either mismatch.
- `SafRootEntry` repeats `LocalRootEntry` with only `kind` narrowed. It can be a
  type alias (`Omit<LocalRootEntry, 'kind'> & { kind: 'saf_tree' }`).

The per-controller `*TabLike` interfaces are deliberately narrow test seams and
should not be replaced with a permissive global type. The problem is the
absence of a canonical wire type behind those seams.

**Recommendation:** generate TypeScript from the Rust serde models/DTOs, or add
a checked schema/fixture contract. Start with `UserPreferences`, `TabSummary`,
and `ServiceStatusResponse`; make `tabs` a typed vector rather than `Vec<Value>`.
If codegen is too large, add a test that serializes representative Rust values
and validates the field/type contract consumed by TypeScript, and make
`StoredPreferencesShape` an alias of the corrected `UserPreferences`.

### P2: Android/Linux Unix primitives are exact copies, not merely similar policy

**Paths**

- `crates/sshboss-platform/src/android.rs:252-427`
- `crates/sshboss-platform/src/linux.rs:86-200`
- `crates/sshboss-platform/src/lib.rs:106-108` (unconditional `pub mod android`)
- `crates/sshboss-platform/src/lib.rs:110-228` (`fallback_unix`)

Exact Unix duplicates include:

- `format_permissions`
- `set_mode`
- `ensure_private_dir`
- `open_private_temp_file`
- `create_exclusive_private_file` (near-exact; Android factors `private_options`)
- `open_regular_file_no_follow`
- `file_identity`
- `create_fifo`
- `create_private_file`
- `sync_directory`
- `atomic_replace`

The earlier audit described `android.rs` and `linux.rs` as mutually exclusive
`cfg(target_os)` modules. That is true of the `sys` aliases, but **not of
compilation**: `pub mod android;` is unconditional, so on a Linux host both the
Linux and Android module bodies compile, and Android's Unix branch compiles
because Android is Unix. Only one is selected through `sys`. The copies can
still drift in source and tests.

`fallback_unix` is a third implementation for other targets. Some differences
are intentional (for example its `sync_directory` refusal), but it also has
weaker private-file creation than the Linux/Android path. That should be an
explicit support decision, not an accidental consequence of being a fallback.

**Recommendation:** extract an internal Unix filesystem-primitives module used
by Linux and Android for the exact functions above, leaving Android roots,
`SSHBOSS_ANDROID_FILES_DIR`, SSH-agent behavior, non-Unix test fallbacks, and
Windows-specific DACL/reparse handling outside it. Either share the appropriate
Unix pieces with `fallback_unix` or document why that target family is
intentionally weaker.

### P2: test-support repeats server and wire scaffolding across protocols

**Paths**

- `crates/sshboss-test-support/src/dav_server.rs:429-470`
- `crates/sshboss-test-support/src/s3_server.rs:277-324`
- `crates/sshboss-test-support/src/ftp_server.rs:98-150`
- `crates/sshboss-test-support/src/proxy_server.rs:105-150`
- `crates/sshboss-test-support/src/lib.rs:610-737`
- `crates/sshboss-test-support/src/sftp_server.rs:301-444`

The four server `start` functions repeat the same runtime construction,
loopback bind, readiness channel, accept loop, `TCP_NODELAY`, per-connection
task, and shutdown channel. The near scan reports DAV/S3/proxy pairs at
0.91–0.94. The protocol handlers and TLS setup differ; the listener harness
does not. A generic "spawn a loopback listener with this connection handler"
helper would leave the protocol fixtures explicit.

The two SSH test servers also duplicate handler mechanics:

- `channel_open_session` is an exact 10-line clone (`lib.rs` and
  `sftp_server.rs`).
- `auth_none`, `auth_password`, `subsystem_request`, and `exec_request` differ
  mainly in credential lookup and which filesystem/shell handler they spawn.
  The shared channel-map plumbing can be a helper while keeping each server's
  authentication and command behavior visible.

Smaller copies in the same crate:

- `ftp_server.rs:257-292` and `sftp_server.rs:604-631` implement the same
  slash-segment normalization and root mapping; FTP only adds cwd resolution.
- `ftp_server.rs:160-164` and `s3_server.rs:334-338` write a CA PEM to a file;
  only the filename differs.
- `http1.rs:467-475` (`format_ftp_compact_utc`) and `ftp_server.rs:294-305`
  (`format_compact_utc`) format the same value; the local FTP copy can call the
  shared HTTP-test helper.

**Recommendation:** extract the loopback listener harness and a few mechanical
helpers, not the protocol servers themselves. Keep the independent percent
decoder and signature verification in test-support where fixture independence
is useful; the earlier audit deliberately retained those boundaries.

### P2: xtask has a reusable process runner, file walker, and probe helpers

**Process execution**

- `crates/sshboss-xtask/src/android_smoke.rs:184-213` (`adb_checked`,
  `adb_exec_out_bytes`)
- `crates/sshboss-xtask/src/android_ui_driver.rs:78-94`
  (`ProcessAdbDriver::adb`)
- `crates/sshboss-xtask/src/desktop_smokes.rs:69-82` (`run_xdotool`)
- `crates/sshboss-xtask/src/desktop_vault_smoke.rs:105-119` (`run_checked`)
- `crates/sshboss-xtask/src/live_kerberos_ci.rs:201-220`
  (`run_checked_with_env`)

All are the same "spawn, capture output, map spawn error, reject nonzero status"
flow. The near scan reports 0.89–0.97 among them. They differ in whether stdout
and stderr are both included and in their exact messages. A
`smoke_support::run_captured(program, args, envs)` returning `Output` plus a
thin checked wrapper can preserve those messages while owning the mechanics.

**File walkers**

- `crates/sshboss-xtask/src/android_project.rs:104-116`
  (`find_files_named`)
- `crates/sshboss-xtask/src/android_signing.rs:675-689` (`collect_apks`)
- `crates/sshboss-xtask/src/android_sdk.rs:190` (`walk_matching_files`)
- `crates/sshboss-xtask/src/repo_hygiene.rs:61-93` (`should_skip_rel`,
  `walk_all_files`)
- `crates/sshboss-xtask/src/wayland_compatibility.rs:67-75` (`is_fixture`)

The first four repeat recursive directory traversal with different leaf
predicates; `should_skip_rel` and `is_fixture` are the same component-filter
shape over different constants. A shared walker with a predicate would also
make the symlink-following behavior consistent, which is preferable to leaving
four independent traversals.

**Other mechanical duplicates**

- `crates/sshboss-xtask/src/windows_automation_smoke.rs:89-93` and
  `crates/sshboss-xtask/src/windows_container_gui_smoke.rs:68-73` are the same
  GitHub workflow-error escaper.
- `crates/sshboss-xtask/src/native_listeners.rs:142-165` and
  `crates/sshboss-xtask/src/windows_native_listeners.rs:51-83` are the same
  unauthenticated loopback probe, with slightly different read-error policy.
  The policy can be an argument rather than two socket implementations.

`smoke_support.rs` already owns temp directories and log tails from earlier
passes. It is the natural owner for these helpers too.

### P3: PPK validation reparses key components for each output format

**Paths**

- `crates/sshboss-crypto/src/ppk.rs:501-690`
  (`build_validated_openssh_keypair_payload`)
- `crates/sshboss-crypto/src/ppk.rs:873-1024` (`ppk_to_pkcs8_pem`)

`ppk_to_pkcs8_pem` first calls
`build_validated_openssh_keypair_payload(&ppk, &plain)?` at line 881 and then
starts another full parse at line 883. Both paths parse the same public and
private blobs, validate RSA/DSA/ECDSA/Ed25519 components, and then serialize a
different output format. Exact detector hits include the DSA blocks around
lines 599 and 993.

Calling validation first means accepted inputs are already consistent; this is
mainly duplication and unnecessary work, not evidence of two conflicting key
parsers. A parsed `ValidatedPpkKey` enum would preserve the current acceptance
checks and let OpenSSH and PKCS#8 serializers be pure encoding functions. That
is safer than adding a third ad hoc parser.

The legacy encrypted-PEM AES-CBC branches at `ppk.rs:1170-1213` also contain
two near-identical CBC loops for AES-128/192; a generic block-cipher helper can
cover them without changing the AES-256 path.

### P3: Android raw-channel code has mechanical DTO/base64 duplication

**Paths**

- `crates/sshboss-tauri/src/android.rs:553-813` (`RawSafProvider` for
  `RawKotlinChannel`)
- `crates/sshboss-tauri/src/android.rs:815-993` (`RawContentReader`,
  `RawBiometricCipher`, `RawKeystoreCipher`)

`list_children` and `stat_doc` define the same `MetaDto` and mapping to
`RawSafMetadata`; the base64 result decoding is repeated in the SAF chunk,
content chunk, biometric, and keystore methods. `create_dir_doc` and
`rename_doc` are an exact 27-line function-shape clone apart from command and
reply field names.

These are local adapter cleanups: a shared `SafMetadataDto`, a
`decode_base64_field` helper, and a small `call_for_field` helper would remove
the repetition without moving Android policy into Kotlin. The domain rules are
already correctly concentrated in `sshboss_platform::android::host`.

The stable `AndroidState` proxy in `crates/sshboss-tauri/src/android.rs:256-355`
is **not** accidental duplication. It implements `SafBridge`/`KeystoreBridge`
while holding replaceable inner bridges so the process-wide
`CommanderService` survives Activity recreation and can be constructed before
the Kotlin plugin registers. Its delegation is the point of the type.

### P3: external-URI validation is triplicated, but for defense in depth

**Paths**

- `ui/src/platform/native.ts:43-59` (Web URL precheck)
- `crates/sshboss-platform/src/android_host.rs:83-139`
  (`validate_external_uri`)
- `crates/sshboss-tauri/src/android.rs:94-102` (calls the Rust validator)
- `crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt:524-540` (OS-boundary
  recheck)
- `crates/sshboss-xtask/tests/android_manifest.rs:296`, `:329` (requires both
  the Rust validator and Kotlin command to exist)

The three checks are not byte-for-byte equivalent. For example, Rust rejects
port 0 and nonnumeric ports; Kotlin checks only scheme and host; the browser
uses `URL` and also rejects embedded credentials. The native Rust validator is
the authoritative policy for the Tauri command, the Kotlin check is a final
guard immediately before `startActivity`, and the TypeScript check gives the
page a boolean answer without a bridge round trip. Keeping all three is
reasonable, and the repository test explicitly encodes the two-layer native
expectation.

The sharing issue is drift in the test matrix. A common table of accepted and
refused URI strings, mirrored in the Rust, TypeScript, and Kotlin/instrumented
tests, would verify that the intentionally different implementations agree on
the intended policy. Do not replace the Kotlin guard with a call back into the
WebView, and do not make the page the sole authority.

### P3: small UI clones worth local extraction

**S3 version actions**

`ui/src/components/s3-dav-tools.ts:343-381` has `deleteS3Version` and
`restoreS3Version` as an exact 19-line function-shape clone: active-tab guard,
POST, failure toast, success toast, refresh versions, refresh remote. A shared
`runS3VersionAction({ endpoint, failureMessage, successMessage, ... })` leaves
the two public controller methods intact.

**Viewer operation queues**

`ui/src/platform/kdrive-viewer-session.ts:188-204` (`enqueueTransport`) and
`ui/src/platform/rdp-viewer-session.ts:108-125` (`enqueue`) are the same
serialized-input queue with backpressure, closed checks, error callback, and
pending-count decrement. They differ only in messages and `fail` signatures.
A small serial queue helper with callbacks would preserve their distinct
transport behavior while removing a race-prone duplicate.

**Pasted session URL**

`ui/src/components/session-interchange.ts:252-273` duplicates parse → close
modal → open site manager → clear selection → fill form, with one method adding
the final connect. A private helper taking `connect: boolean` is straightforward.

**Deliberately not extracted**

- `ui/src/components/s3-dav-tools.ts:419-720` repeats active-tab/read-input/
  POST/status scaffolding across WebDAV lock/property/ETag methods. Those
  methods have different state updates and user-facing recovery paths; a generic
  RPC form framework would obscure them more than it helps.
- `switchSiteFormTab`/`switchPrefTab` already delegate to the shared
  `activateTabPane`; their remaining clone is only the call shape.
- `kudPermissionsChanged`/`syncPermissionsChanged` are a six-line DOM toggle.
- `reviewController`/`backupReview` lazily construct the same imported
  component with different element IDs. Both are acceptable local adapters.
- `updateRemoteDesktopScriptToolbarState` and
  `updatePrefInstallScriptToolbarState` already share
  `installerScriptToolbarState`; only DOM assignment remains local.

### P3: protocol HTTP helpers have small exact copies

**Strong ETag predicate**

- `crates/sshboss-proto/src/s3.rs:471-474`
- `crates/sshboss-proto/src/webdav.rs:1231-1234`
- `crates/sshboss-service/src/lib.rs:949-952`

All three are the same predicate: quoted, at least two characters, no inner
quote, no controls. `sshboss-proto` can own one public helper used by S3 and
WebDAV; the service, which already depends on proto, can use it for editor
conditional requests. Protocol-specific error strings stay at call sites.

**RFC 3986 encoding**

- `crates/sshboss-proto/src/uri.rs:4-14` (`encode_component`)
- `crates/sshboss-service/src/tabs.rs:1395-1405`
  (`percent_encode_userinfo`)
- `crates/sshboss-crypto/src/sigv4.rs:48-67` (`uri_encode`)
- `crates/sshboss-test-support/src/http1.rs:524-536` (`uri_encode`)

The first two are the same unreserved-byte encoder. The SigV4 and test-support
versions are also the same encoder with a `keep_slash` option. A shared
RFC 3986 byte encoder (optionally preserving `/`) would remove the copies while
leaving SigV4 canonical-query rules and service userinfo policy in their
modules. `sshboss-xtask/src/android_cdp.rs:144-160` must not be folded into
that helper: it intentionally implements ECMAScript `encodeURIComponent`'s
larger unreserved set (`!'()*`).

**Byte-size parser**

- `crates/sshboss-engine/src/url_and_raw/raw_settings.rs:832-851`
  (`parse_byte_size_setting`)
- `crates/sshboss-service/src/tabs.rs:307-326`
  (`parse_s3_byte_size_field`)

They parse the same `digits + suffix` shape with different accepted suffixes
and messages (the service adds `KIB`/`MIB`). A shared parser with a suffix-set
option would preserve behavior. Note that
`crates/sshboss-xtask/src/shared_frontend.rs:351` currently asserts the service
function's name, so that source-contract test must be updated with any
extraction.

## Reviewed and intentionally not consolidated

| Area | Conclusion |
| --- | --- |
| `sshboss-platform/src/lib.rs:320-394` `LocalFs` vs `sshboss-proto/src/lib.rs:359-628` `RemoteSession` | Different sync/async, error, and capability contracts. `LocalSyncSession` in `sync_planner.rs:1511-1665` is the intentional adapter that lets local-to-local sync reuse the remote planning engine; merging the traits would erase that boundary. |
| `SecretVault` implementations (`NativeSecretVault`, `PasswordSecretVault`, `ContainerSessionVault`, `DefaultOsVault`, `UnavailableContainerVault`) | These are storage/lifecycle backends, not copies. `ContainerSessionVault` already delegates blob sealing to `password_vault`, `DefaultOsVault` delegates to `NativeSecretVault`, and the unavailable implementation fails closed. Master-key generation and legacy raw/base64 loading have different owners by design. |
| `sshboss-platform/src/password_vault.rs` vs `android_host.rs` keystore envelope | The Android adapter owns IV/ciphertext framing and Keystore calls; the password vault owns the outer `SSHBKST1`/`SSHBVLT1` lifecycle. Biometric encryption uses a distinct user-authenticated key. This layering is intentional. |
| XML escaping | `sshboss-proto/src/xml.rs` handles protocol request text; `sshboss-engine/src/xml_log.rs:120-153` preserves attribute whitespace and strips invalid XML 1.0 controls. Test-support already re-exports the proto helper. S3/WebDAV already share `reject_xxe_declarations` and `parse_http_date`; `xtask/src/xml_schema.rs` is XSD validation, not another escaper. |
| XML helper location | `reject_xxe_declarations` and `parse_http_date` live in `webdav.rs` but are imported by S3. Ownership is odd, but the code is shared, not duplicated. Moving them to a generic proto HTTP module is optional tidying. |
| Windows filesystem primitives | `windows.rs` uses extended-length paths, DACLs, reparse-point flags, and `MoveFileExW`; it is not interchangeable with Unix `rename`/mode handling. |
| Protected-file readers | `protected_file::read` and `session_store::read_ini_text` have similar read/decrypt shapes, but one handles binary domain-separated protected files and the other a text INI envelope with different vault hooks and error contracts. |
| `restore_journal::read_file` vs `vault_keys::read_file` | Already reviewed in the previous audit: return types and user-visible errors differ. Both use the shared `open_private_file_no_follow`; that is the appropriate sharing level. |
| Test protocol servers' behavior | Keep SFTP/FTP/DAV/S3/proxy request handling explicit so fixtures can model protocol-specific failures. Share only listener/channel mechanics. |
| UI controller `*ElementLike`/`*TabLike` interfaces | These are injectable test seams, not copies of `types/api.ts`. Narrow shapes keep tests honest. |
| UI tab switching, permission-octal toggles, lazy backup review | Their shared helper is already extracted, or the remaining clone is a few lines of component-local DOM wiring. |
| `percent_decode` variants | Platform's lossy decoder, strict session URL decoders, D-Bus/URI test decoders, and form-urlencoded decoding have different malformed-input and `+` contracts. Share only exact strict decoders if a single owner is desired. |
| `sshboss-xtask` test fixture scratch directories | Exact temp-dir helpers remain in engine/service/platform test modules. They are short, test-local, and often intentionally use different naming; sharing them across crates would add dev-dependency coupling for little gain. |
| `sshboss-crypto/src/sigv4.rs::hmac_raw` vs test-support `hmac_sha256` | Keeping an independent fixture-side signature check is useful; it is only five lines over the same standard HMAC primitive. |

## Recommended order

1. Align filemask semantics or explicitly document/test the UI subset; this is
   the only finding with an already-visible behavioral inconsistency.
2. Extract the two one-way sync comparison functions and add direction-shared
   tests.
3. Centralize SAF child URI construction and the strict service filename
   predicate, keeping the other policy families separate.
4. Refactor S3's private multipart-copy and ListObjectsV2 paging paths.
5. Establish one Rust-to-TypeScript contract source and fix the concrete
   `UserPreferences`/`TabSummary` drift first.
6. Share Unix filesystem primitives between Linux and Android with behavior
   tests for both targets.
7. Extract the Argon2id/AES-GCM primitive layer without changing any envelope
   byte format; verify existing golden vectors before and after.
8. Clean up test-support/xtask harness mechanics and the small PPK, Android,
   UI, URI/ETag, and byte-size copies.

## Remediation status

Every actionable finding above has been addressed on this branch. The
implementations preserve the protocol and platform boundaries called out in
this audit:

| Finding | Resolution in this branch |
| --- | --- |
| One-way sync comparison clone | `sync_planner::one_way_differs_for` now owns the shared checksum/compare algorithm. `OneWayDirection` supplies the timestamp verdict; both public planning paths call the same implementation. |
| S3 multipart-copy and ListObjectsV2 clones | `S3Session::multipart_copy` owns UploadPartCopy framing, completion, and abort behavior for restore and normal copy. `for_each_list_objects_v2_page` owns continuation paging, repeated-token refusal, and XML parsing; callers only aggregate `S3ListPage`. `unique_xml_child_text` covers both multipart confirmation responses. |
| Filemask semantic drift | `filemask_matches` now delegates to the authoritative `FileMask` parser/matcher for the name-only subset. The UI helper documents and mirrors that subset, including case-sensitive matching, `*.*`, Unicode `?`, comma/semicolon tokens, and directory traversal. `fixtures/masks/conformance.json` is exercised from both Rust and TypeScript. Transfer-only size/date/path criteria remain outside the UI helper. |
| SAF child URI construction | `sshboss_platform::append_saf_child_uri` is the single constructor used by platform, engine, and service callers, including the sync planner's higher-level wrapper. |
| Strict filename validation copies | Strict service sites delegate to `sshboss_engine::transfer::safe_tree_name`. `ops::is_remote_listing_component` separately owns the permissive-colon remote-listing family; the trimming GUI, Android display-name, export-count, and SCP validators remain deliberately distinct. |
| Argon2id/AES-GCM mechanics | `sshboss_crypto::kdf_aead` owns Argon2id parameters, key derivation, and nonce-explicit AES-256-GCM seal/open. The `SSHBDAT1`, `SSHBVLT1`/`SSHBBLB1`, and portable-backup envelopes retain their own headers, AAD, limits, nonce generation, and error text. |
| Rust/TypeScript contract drift | `UserPreferences`, `TabSummary`, and `ServiceStatusResponse` now include the production fields. `ServiceStatusResponse.tabs` is `Vec<TabSummary>`. `fixtures/api/status-contract.json` is deserialized by Rust and checked with `satisfies` in `ui/src/types/api-contract.ts`; TypeScript runs the check during type-checking. `StoredPreferencesShape` derives from `UserPreferences`, and `SafRootEntry` narrows `LocalRootEntry`. |
| Android/Linux Unix primitives | `sshboss-platform/src/unix_fs.rs` owns the shared private-file, no-follow open, identity, FIFO, mode, and directory-sync mechanics. Linux and Android re-export them; the generic non-Linux/Android fallback keeps its explicit support policy. |
| Test-support server scaffolding | `spawn_loopback_server` and `shutdown_test_server` own listener/runtime/shutdown mechanics. `test_auth_none`, `test_auth_password`, `accept_session_channel`, and `accept_request_channel` cover SSH handler plumbing. FTP/SFTP path mapping, CA PEM writing, and compact UTC formatting use shared mechanical helpers while protocol behavior stays in the fixtures. |
| xtask process/file/probe helpers | `smoke_support` now owns captured/checked process execution, predicate-driven file walking, component filters, GitHub workflow escaping, and loopback probes with explicit read-error policy. Smoke modules supply their existing diagnostics and environment. |
| PPK repeated parsing | `ValidatedPpkKey` parses and validates components once; OpenSSH and PKCS#8 serializers consume it. Legacy PEM AES-CBC decryption shares a generic block-cipher helper for AES-128/192, with AES-256 behavior unchanged. |
| Android raw-channel DTO/base64 copies | One `SafMetadataDto`, shared base64 decoding, and small reply/field adapters replace the repeated local definitions. The stable `AndroidState` proxy and domain policy remain in place. |
| External-URI validation matrix | `fixtures/external-uris.json` is consumed by the Rust and TypeScript tests and by the Android source-contract test. The browser precheck, authoritative Rust validator, and Kotlin OS-boundary recheck remain separate defense-in-depth layers. |
| Small UI clones | S3 version actions share `runS3VersionAction`; KDrive/RDP input uses `serialized-operation.ts`; session URL inspection/connect shares `applyEnteredSessionUrl(connect)`. The intentionally local WebDAV/DOM wiring listed above was not over-abstracted. |
| Protocol HTTP helpers | `sshboss_proto::valid_strong_etag` is shared by S3, WebDAV, and the service. `sshboss_crypto::encoding::rfc3986_encode` owns the RFC 3986 byte encoder for proto, service userinfo, SigV4, and test-support. `sshboss_engine::byte_size` owns digit/suffix splitting and checked scaling while callers retain their suffix sets and messages. |

The entries in **Reviewed and intentionally not consolidated** remain intentional
boundaries. In particular, no generic vault format, universal filename
validator, cross-protocol filesystem trait, generic RPC form framework, or
unified external-URI authority was introduced.

## Verification after remediation

The original audit was performed without a Rust toolchain in the sandbox. The
remediation was subsequently validated in two ways.

### Local checks

- `npm --prefix ui run typecheck` (`tsc --noEmit`): passed.
- `node --test ui/tests/*.test.mjs`: 223 tests passed, 0 failed.
- `node ui/tests/ClientTest.cjs ui/dist/index.html`: exited successfully.
- `node ui/tests/LocalizationTest.cjs ui/dist/index.html`: 182 checks passed,
  0 failed.
- Re-running `jscpd@5.4.3` with `--min-lines 5 --min-tokens 50` found 678 Rust
  clone reports covering 6,348 of 155,457 lines (4.08%, down from 713 reports
  and 6,762 lines), and 27 TypeScript clone reports covering 241 of 20,920
  lines (1.15%, down from 29 reports and 257 lines). These counts remain
  leads, not a defect total; test modules and overlapping ranges still account
  for much of the reported duplication.

### GitHub Actions checks

`cargo` and `rustc` are not installed in the local sandbox, so Rust compilation
and tests ran on GitHub-hosted Ubuntu runners using the repository toolchain:

- Compile-only run `49613352478` at `dc22fac04` passed and compiled every
  workspace test target for all affected crates with `--locked`.
- Test run `49615714910` at `e21705fa4` ran
  `cargo test --locked --no-fail-fast` for `sshboss-platform`, `sshboss-types`,
  `sshboss-i18n`, `sshboss-crypto`, `sshboss-terminal`, `sshboss-tauri`,
  `sshboss-test-support`, `sshboss-xtask`, `sshboss-proto`, `sshboss-engine`,
  and `sshboss-service`, with `RUST_MIN_STACK=16777216` and the
  `SSHBOSS_LIVE_SFTP`, `SSHBOSS_LIVE_SFTP_BACKUP`, `SSHBOSS_LIVE_PROXY`,
  `SSHBOSS_LIVE_WEBDAV`, `SSHBOSS_LIVE_FTP`, `SSHBOSS_LIVE_FTPES`,
  `SSHBOSS_LIVE_FTPS_IMPLICIT`, `SSHBOSS_LIVE_S3`, and `SSHBOSS_LIVE_SCP`
  fixture lanes enabled. Every Rust test target passed. The only skipped test
  was the workflow-policy assertion that rejects any non-master push trigger:
  the temporary validation workflow itself was that non-master trigger.
- Final run `49625225315` at `435b33f24` removed the temporary lane from the
  runner's workspace before testing, then ran the same full workspace command
  with no skipped tests, followed by `npm ci --prefix ui` and the complete
  `npm --prefix ui test` (type-check, bundle build, 223 Node tests,
  `ClientTest.cjs`, and `LocalizationTest.cjs`). The run concluded
  successfully, including the workflow-policy test, all protocol fixture
  lanes, and the UI suite. The reporting lane is absent from the delivered
  tree.

### Remaining limits

- Android/Gradle compilation and emulator/SAF workflows, Windows native smoke
  tests, and the live KDrive/RDP integration lanes require their dedicated CI
  jobs or hosts; they were not runnable from this Linux sandbox.
- Rust formatting and Clippy are not repository-defined gates (there is no
  rustfmt/clippy configuration or workflow invocation). The touched Rust files
  retain the surrounding style; no wholesale reformat was applied.
- The validation evidence above covers the consolidation sources and generated
  UI bundle on Linux. Platform-specific lanes must still run in their normal
  CI environments before a release.

# Transfer capability contracts

Implementation-facing design. Neither contract enables a capability; existing
safety refusals remain. Shipped behavior is described in
[transfer safety](transfers-synchronization-and-editing.md) and its
[resume section](transfers-synchronization-and-editing.md#resume).

## Resume capability contract

Implementation-facing design. This document does not enable a capability. Existing safety refusals remain. See [current safety guarantees](transfers-synchronization-and-editing.md#resume) for shipped behavior.

### Current matrix

“Conditional” relies on the server honoring conditions; “best effort” is not a
snapshot. Scheme aliases inherit their protocol family, not new guarantees.
These rows describe individual files, binary mode and trusted native destination
paths unless stated otherwise. They do not cover directory resume.

| Path | WebDAV | S3 | FTP/FTPS | SFTP | SAF endpoint |
| --- | --- | --- | --- | --- | --- |
| GUI verified download resume | Conditional strong ETag | Conditional ETag; confirm version where selected | Explicit per-transfer best-effort approval | Explicit per-transfer best-effort approval | Refused |
| Ordinary engine download resume | Conditional strong ETag | Conditional ETag/version rules | Explicit best-effort approval | Explicit best-effort approval | Not implied by native-file API |
| GUI upload resume | Refused | Refused | Refused | Refused | Refused |
| Guarded FTP/SFTP upload resume | Not this path | Not this path | Refused: the stage is the server's to name (`STOU`), so a retry cannot find it again | Refused as a fresh publish; resumable only as the acknowledged staged publish below | Not this path |
| Acknowledged staged SFTP publish resume (`-resume` under `sftpriskypublish`) | Not this path | Not this path | Not this path | Explicit per-transfer best-effort approval; the stage is `<destination>.filepart`, a found smaller stage is continued only after `verify_partial_prefix` compared every byte with the local source through the session's own `verify_prefix_if_match`, and a stage of other bytes is discarded and the whole file written again (audit 49700ea, L4) | Not this path |
| Internal S3 multipart retry | Not this path | Matching part digests, source length and endpoint/account checkpoint scope | Not this path | Not this path | Not implied |
| ASCII resume / directory resume | Refused | Refused | Refused | Refused | Refused |

SCP/SSH-shell transfers have no resume promise in this contract; retain the
existing refusal/capability policy. The acknowledged SFTP publish's resume is
the one upload resume this contract has, and it keeps the invariants below as
follows: the approval is bound to the operation and to the stage's identity
tag (its size and time as the session reads them), a fresh stage is created
exclusively, a stage that fails the comparison is never published, and nothing
pins the stage or the local source against changing during the rest of the
upload - which is why the approval is explicit and the mode best-effort. The
FTP publish keeps its fresh-copy refusal for the reason in its row: a
client-named stage would need an exclusive create FTP does not have, and two
concurrent publishes of one destination would share it. Fresh upload and
append are different operations and cannot be used to bypass a resume
refusal. Internal multipart retry is not GUI upload resume or a multi-process
checkpoint ownership guarantee.

### Invariants for every proposed extension

1. Bind approval to operation identity, source, destination, mode and validator.
   A changed endpoint/account/path/mode invalidates the approval/checkpoint.
2. Preserve the original checkpoint. Copy it into a private stage, verify that
   copy, and continue there. Never mutate or consume the original on failure.
3. Reject missing/weak validators for conditional mode. Size/mtime equality is
   not content identity; never silently fall back to best effort.
4. A refused, cancelled or failed verification must not publish the stage or
   delete the source. Publication must apply the operation's no-replace or
   conditional-overwrite contract, not a preflight existence check alone.
5. Keep pathname/ancestor trust limitations explicit. Same-account adversaries
   and providers without stable handles are not solved by a metadata check.
6. Persist only owned checkpoints and non-secret provenance. Do not record
   credentials, signed URLs or bearer tokens in checkpoint diagnostics.

### First candidate: conditional GUI upload resume — not approved yet

Start with one protocol, native regular-file source, binary mode, absent final
destination and an explicitly owned remote stage. Do not start with FTP/SFTP,
SAF, append, overwrite or directory support. WebDAV and S3 need separate
implementations: a WebDAV byte-range write cannot be inferred from GET range
support; an S3 multipart upload ID does not confer safe checkpoint ownership.

Before implementation, choose and review the protocol/stage ownership mechanism,
remote validator and local source identity strategy. A source descriptor plus
size/mtime is insufficient to prove unchanged content. Hash matching confirmed
parts on retry; define how changes during the attempt are detected. Abort
without final publication when identity cannot be established. Define exclusive
checkpoint ownership across processes before adopting persisted upload IDs.
Require a bounded cleanup policy that cannot delete another writer's object.

### Required acceptance matrix

Run each implemented extension against a conforming fixture and a real supported
server, on Linux and Windows; SAF additions additionally require physical-device
provider results. Every failure test inspects source, original checkpoint,
private stage, final destination and retry behavior.

| Case | Required outcome |
| --- | --- |
| Matching unchanged prefix/source | Complete only under the selected publication condition |
| Changed prefix, same length/mtime | Refuse; retain original checkpoint and source |
| Weak/missing/changed ETag or wrong version | Refuse; no silent downgrade |
| Server ignores range/precondition | Detect invalid response; no publication |
| Destination appears before publication | No replacement in create-only mode |
| Cancellation before/during verification or transfer | No source deletion; report owned stage/checkpoint disposition |
| Lost publication response | Report unknown outcome, not success or automatic destructive retry |
| Different endpoint/account/path or concurrent retry | Reject checkpoint adoption or serialize by durable ownership |
| Source truncated/extended/replaced during attempt | Refuse completion when identity is not established |
| ASCII, directory, SAF or unsupported protocol | Refuse before transfer mutation |

Outcome UX must distinguish refusal, retained checkpoint, published result and
unknown publication. Existing API/queue fields are not asserted to implement
all these proposed distinctions. Add schema/UI work in the extension PR, with
compatibility tests, before promising them to users.

### Post-5e574c1 prerequisite: initiation authority

Multipart initiation now requires the expected result root, exact bucket/key,
and unique direct scalar Bucket/Key/UploadId fields. Empty or padded IDs,
duplicate fields and nested IDs are refused before checkpoint adoption or part
submission. Ambiguous initiation can leave an orphan upload on the server;
without a trusted ID the client must not guess an abort target. Server lifecycle
cleanup remains necessary. This is not conditional publication, immutable
source capture, restart reconciliation or GUI capability enablement.

### Immutable capture building block (not GUI integration)

`sshboss_engine::upload_snapshot::UploadSnapshot` captures a reader through EOF
under a caller-selected limit capped at 16 MiB. It retains zeroizing bytes,
computes SHA-256 over that captured sequence and exposes independent read-only
cursors. Later changes to the original input do not change retry bytes. It
checks cancellation before each read and before success; synchronous blocked
reads themselves are not interruptible. Read errors, cancellation and one-byte
limit overflow return no partial snapshot. No temporary plaintext file is made.

This is **not** an atomic filesystem snapshot. Concurrent source writes during
capture may yield a mixed sequence. The hash identifies the captured sequence,
not a current path or permission to delete it. The caller must review that
semantic, enforce policy and run capture off the GUI event loop. Nothing is
persisted for restart: encrypted durable capture, ownership/retention/quota,
recovery identity and conditional publication/reconciliation still need design
and implementation. The helper is not wired to production upload routes and
must not be used as evidence that GUI upload resume is implemented. Files over
16 MiB need a separately reviewed disk-backed or filesystem-snapshot strategy.

#### Encrypted capture codec

UploadSnapshot now offers `seal`/`restore` through an authenticated SecretVault,
with no plaintext fallback. Its versioned domain-separated binary payload binds
a canonical operation SHA-256, exact length, captured-byte hash and bytes.
Restore requires the independently retained expected operation digest and checks
ciphertext/plaintext bounds, authenticated decoding and exact content identity.
The caller must define canonical operation identity from endpoint/account,
destination, mode and publication condition; a digest read from the same record
is not independent verification. Raw credentials and signed URLs must not be
used as operation labels. The vault must bound its own decryption allocations.

The codec performs no persistence, fsync, ownership locking, quota, deletion or
publication. It does not prevent rollback to an older valid encrypted record;
durable operation state/generation and publication reconciliation must do that.
Capture reserves its bounded allocation once, avoiding Vec growth leaving old
plaintext allocations behind; this is not an OS swap/core-dump protection claim.

#### Durable operation-state record

`upload_operation::UploadOperation` now integrates the encrypted capture with an
authenticated on-disk publication state record and stable cooperative OS lease.
Creation refuses an existing record; reopen uses a bounded no-follow ordinary
file read, authenticates the outer operation binding and inner capture, and
holds the lease for the handle lifetime. The caller must provide an already
durable, trusted app-private directory. The stable `.lock` file is never removed.

`Prepared -> Publishing -> Published | Unknown` is the only forward path.
`begin_publication` atomically replaces/syncs the record and then syncs its parent;
it must succeed before any publication-capable request. Recovered Publishing is
always Unknown, not resumable Prepared. A failed state write poisons the handle
and exposes Unknown; no second attempt is permitted without reopening. Confirm
only a strictly validated remote result; unconfirmed/cancelled attempts use
Unknown. There is no reset API and no source-delete or automatic cleanup API.

This is engine state/storage integration, **not queue/UI/network integration**.
The queue must independently retain/derive canonical identity, call the barrier
before the exact bound publication request, and handle finish failures as
unconfirmed. Scope, ownership and generation still need queue integration.
Operation digest names are per-operation: a new deliberate operation needs a new
identity, not a reset of an old one. Authenticated storage does not prevent a
same-account adversary replaying an older valid Prepared record. Directory
ancestor trust, old/noncooperating clients, disk quota, retention and explicit
unknown-outcome reconciliation remain outside this increment. Do not delete
stable lock files or enable GUI resume on the strength of these APIs alone.

#### Network publication, reconciliation and explicit retention

UploadTarget canonicalizes the create-only binary S3 operation scope, object path
and unique nonce into its digest. The caller must independently bind the supplied
session to the scope digest; RemoteSession does not expose an authenticated
account identity to compare here. UploadOperation::publish_create_only checks the
target digest and S3 scheme, persists Publishing, then invokes only
upload_exclusive using the retained snapshot. It persists Published only on the
expected confirmed byte count. Errors or a dropped in-flight future cannot make
that operation automatically retryable. No ordinary upload or object delete is
used as fallback. The queue still needs cancellation-aware execution integration.

Explicit reconcile_destination is allowed only for nonempty Unknown operations:
it fetches an ETag then verifies the full captured sequence with conditional
range validation (including remote total length). Mismatch, absence, unsupported
validation and transport failure leave Unknown. Success persists the distinct
DestinationVerified state: matching bytes were observed, not proof this operation
published them or that they remain unchanged. Empty-object reconciliation stays
manual. No operation resets to Prepared and no source deletion is authorized.

A stable directory quota lease serializes final-record budget checks with
replacement and retirement among cooperating writers: at most 64 capture records
and 256 MiB aggregate final-record bytes. This is not an OS disk quota: temporary
replacement files, crypto buffers, unrelated files, retained tombstones/lock
files and noncooperating writers are outside that budget. Busy quota leases fail
closed before sending publication. There is no age-based eviction of Unknown.

retire_confirmed explicitly removes only Published/DestinationVerified captures.
It first writes and directory-syncs a compact encrypted retirement marker, then
removes the bulky capture and syncs again. Create/open refuse any retirement
entry, so stale callers cannot reuse that identity. Stable locks and tombstones
remain; administrative offline retention of those needs an independent policy
that excludes all writers and stale queue references. Errors can leave both
marker and capture for inspection, never permission to republish. Queue/UI routes,
list/recover indexing, independent identity persistence and supported-server
acceptance are not implemented by these engine APIs.

#### Internal queue adapter and UI state

QueueJob::CapturedUpload now executes the bound engine operation. It holds an
async operation guard, observes cancellation while the network future runs,
drops the future on cancellation and persists Unknown if Publishing had begun.
A dropped request may still publish remotely; the queue preserves the incomplete
publication diagnostic rather than hiding it behind a generic cancellation.
Cancellation before publication leaves Prepared. Retry eligibility requires both
the ordinary queue lifecycle checks and an available Prepared operation; busy,
unknown and terminal records never authorize another request. The API snapshot
exposes only a fixed publication-state code, never capture bytes or identifiers.

The shared GUI renders localized prepared/active/confirmed/unknown/verified
explanations and a captured-upload retry blocker. Unknown and unrecognized codes
cannot become markup. A verified destination does not say this operation owned
publication. There are no GUI reconciliation/retirement buttons yet.

This adapter is internal: no public endpoint creates a CapturedUpload job and
the existing GUI resume refusal remains. A production route must persist the
canonical target/nonce independently, derive and validate session scope against
trusted reconnected session configuration, enumerate/recover records safely and
schedule blocking vault/storage work away from the UI executor. Durable queue
indexing, cancellation/server/native acceptance and explicit reconciliation UI
are still required before capability enablement. Queue clear does not retire
capture records automatically.

#### Post-PR #192: enforced live session scope

The acfb38c audit found the caller-only session-scope obligation still unenforced.
RemoteSession::captured_upload_scope now defaults to None; S3 returns the existing
endpoint/account checkpoint scope derived from its own live configuration.
UploadOperation checks exact scope equality as well as S3 scheme and operation
target identity before any publication-state write or reconciliation request.
This supersedes earlier statements that RemoteSession cannot expose a scope for
comparison. Test doubles must opt in explicitly; merely reporting scheme S3 no
longer permits capture adoption. Other protocols remain default-refusing.

Scope includes TLS mode, case-normalized host, port, resolved region, path style
and access-key identifier, not secret keys or tokens. It does not replace TLS
trust, server authorization, independent durable target/nonce indexing or review
of how account/temporary-credential changes affect recovery policy. Production
reconnection and public resume/recovery routes remain unimplemented.

#### Indexed recovery workflow after acfb38c

upload_recovery::create persists canonical target/nonce metadata before its
capture, under a separate stable index lease; it never recreates an existing
identity. list is bounded/authenticated/no-follow and reports errors for corrupt
or legacy unindexed captures instead of returning an empty success. Recovery
checks the live S3 session scope before adopting a record. The caller still
provides an already trusted/private/durable root. No password or session token
belongs in target metadata; nonce/operation digests are not authorization tokens.

Explicit /api/uploads/recovery/{list,reconcile,retire} POST endpoints require an
unlocked vault and matching connected S3 session. Actions require confirm=true.
The shared queue panel can list records, compare Unknown destinations without
publication, and explicitly retire confirmed/verified captures. Empty captures
remain manual; no action retries publication or deletes a remote/source path.
Blocking workers retain an owned configuration-activity guard across request
abandonment; reconciliation is bounded to 60 seconds. Retirement authenticates
its tombstone and verifies capture absence before freeing the target index.

These paragraphs supersede the earlier statement that no recovery controls or
index exist. They do not enable public capture creation/GUI upload resume. The
existing verified tab reconnect supplies a live session; no credentials are
stored or automatic session dial performed. Orphan/missing-index/partial-retirement
cases stay visible for inspection; no automatic repair or identity invention.

## Safe move capability contract

Implementation-facing design. No additional move combinations are enabled by this document. See [transfer safety](transfers-synchronization-and-editing.md) for current limitations.

### Current route matrix

A “conditional” operation is only as strong as the server's enforcement.
Single-session server moves and staged cross-endpoint moves are distinct routes.
The service's `remote_transfer_async` and transfer enqueue guards, plus queue
execution, are authoritative; protocol support alone does not enable every UI
route. New destinations are required; mask/overwrite approvals do not bypass
move refusals.

| Route | Current boundary |
| --- | --- |
| Native local to native local | New destination, same filesystem; not a cross-filesystem copy/delete promise |
| Native local file to remote | Upload then best-effort local source identity check before deletion; metadata and pathname races remain; FTP destination rename risks require approval |
| Remote file to native local | Guarded protocol-specific download/delete; WebDAV uses conditional GET/DELETE; cancellation checked before delete, not reversible during it |
| Same-session WebDAV move | Strong ETag, no-replace MOVE; directory needs risk approval because collection validators need not cover descendants |
| Same-session SFTP directory move (added, audit f4bf01d E2) | One v3 `SSH_FXP_RENAME` after an `LSTAT` of the destination answered absent; never `posix-rename`, no copy, no delete, no risk approval (nothing is half-done and nothing is deleted); a taken or unlookable destination is refused at the route before enqueueing and again in the request; residual risk is an empty directory created at the destination between `LSTAT` and `RENAME` on a server that replaces regardless (OpenSSH refuses) |
| Same-session other remote file move | Protocol-specific staged route; do not infer native atomic rename from same-session UI selection |
| Cross-session remote file move | Explicit cross-move approval and protocol-specific source deletion guarantees; not an atomic distributed move |
| Cross-server directory move, or a same-session directory move on SCP, FTP or S3 | Refused by remote-transfer route (SCP's shell `mv -f` and FTP's RNTO replace or may; S3 has no rename) |
| Remote directory via local/remote transfer route | Refused |
| S3-source staged move | Unsupported; copy support does not authorize deletion |
| Granted-folder source to remote | Refused: bridge has no conditional source deletion |
| Native-path drop into a grant / other SAF move combinations | All transfer moves with a granted source or destination refuse at API and worker boundaries; copies retain existing risk consent |
| Move with overwrite or file mask | Refused; no implicit merge or filter-then-recursive-delete |

### Required state and outcome model for extensions

This is a proposed model, not a claim that the current queue durably records it.

`planned -> copying -> destination verified -> delete authorized -> deleting -> moved`

At every point, failure/cancellation can leave a partial or complete destination.
Verification is necessary but does not authorize deletion of a subsequently
changed source. Deletion requires current identity/version evidence for exactly
the copied source. If the backend cannot provide that evidence, retain the
source and finish as a copy/incomplete move. Never substitute a fresh read of a
replacement pathname as permission to delete it.

| Outcome | What the UI must say | Retry policy |
| --- | --- | --- |
| Refused before writes | Unsupported/unsafe operation; no transfer started | Change operation, not automatic approval |
| Copy failed or cancelled | Source retained; destination/stage may be partial | Inspect/conditionally clean only owned artifacts |
| Destination verified, source retained | Copy completed, move incomplete; name both endpoints | Revalidate source identity before a separate deletion; do not recopy blindly |
| Delete failed definitively | Destination verified; source deletion failed | Retry only against original identity/version |
| Delete/publication response lost | Outcome unknown; source/destination need inspection | No blind retry or “rolled back” claim |
| Source deletion confirmed | Move completed under stated guarantees | Do not reissue delete |

Cancellation before delete authorization retains the source. Once deletion has
started it may complete despite cancellation; never promise restoration. A
restart must not infer permission to delete from the presence of a destination.
If durable restartable moves are introduced, persist authenticated intent and
ownership without credentials, then revalidate all identities on recovery.

### First candidate: SAF source to remote — blocked on provider capability

The current bridge does not supply conditional deletion. Therefore this chunk
retains the refusal and recommends copy, inspect, then manual deletion. No
combination of size/mtime/re-read hashing alone closes the replacement race
between validation and provider deletion.

Implementation requires a reviewed provider capability to delete exactly the
copied document version (or another equivalent stable-identity guarantee).
Providers lacking it must continue refusing automatic moves. Add an explicit
capability/result interface rather than deriving safety from URI shape or
Android version. Require no-replace/conditional destination publication and
verified destination content before authorizing source deletion. Never use
recursive cleanup to remove a partially selected provider tree.

Directory and masked moves are independent later projects: create a manifest
of selected leaf identities, exclude traversal/symlink surprises, verify each
published leaf and delete only its matching source. Parent removal is allowed
only if empty and still the intended directory. A successful subset must not
cause deletion of unselected or unverified siblings.

### Required failure tests before enabling any extension

- Reject absent capabilities before writes; route-level tests assert no upload
  or delete calls, not just an error string.
- Source replacement, same-size/same-mtime edits and provider document-ID reuse
  between copy and delete must retain the changed source.
- Destination conflict, corrupt/truncated publication, expired validators and
  ignored conditions must never authorize deletion.
- Cancel at each state, including immediately before and during delete; assert
  honest outcome and retained-source behavior where deletion has not started.
- Inject definitive delete failures and lost responses separately. Do not
  conflate “source still exists” with “nothing happened.”
- Crash/reopen after publication and around source deletion; do not replay a
  destructive action without durable identity and outcome reconciliation.
- For directories, modify children during traversal and leave unselected files;
  no recursive source deletion on a partial success.
- Repeat with real SAF providers/physical devices and production servers after
  mock route tests; record versions and limitations. Test native Linux/Windows
  route regressions independently from provider behavior.

Do not implement a generic copy-then-delete fallback to satisfy the UI's move
request. Unsupported safe deletion is a capability boundary, not a retryable
network error.

### Chunk 5 implementation status

All transfer moves involving granted folders now refuse, including local-pane
native/grant and grant/grant moves and remote downloads into grants. API refusal
precedes publication consent and source lookup; workers independently refuse
bypassed jobs before transfer or deletion. The GUI explains the copy/verify/manual
delete alternative, and emulator scenarios now assert refusal and retention.
Copies and explicit manual operations are unchanged. The versioned provider trait
still defaults to Unsupported: Android DocumentsContract.deleteDocument cannot
atomically compare an immutable version and delete. No provider capability is
enabled, and no stat/hash-then-delete substitute is accepted.

Historical successful copy-then-delete scenarios are not evidence for the restricted routes.

### Audit f4bf01d, E2: the first extension this contract gained

The SFTP directory move above is the first route added under "Required state
and outcome model for extensions". Its state model is the shortest one there
is - `planned -> renamed` - because the server does the whole thing in one
request: there is no copying state to fail in, no destination to verify
against a copy, and no source deletion to authorize, since a rename does not
delete. The failure tests the contract asks for reduce accordingly: an absent
capability (every protocol but SFTP and WebDAV) is refused before any write and
the route-level cases assert no request was sent; a destination conflict is
refused at the route and again by the request, and the mock server - which
replaces a taken destination for either request - proves the refusal came
before the request; cancellation before the request leaves the tree untouched
and is pinned. What cannot be tested here is the lost-response case ("Move not
confirmed") against a real server, and the one residual race named in the
matrix. The SFTP rename dialog sends the same request, so the destination
check it always had is no longer the only thing between a rename and a
replaced entry.

# Incomplete-feature audit — `f4bf01d`

> Added by [the `80f5367` audit](incomplete-feature-audit-80f5367.md), 2026-12-06: E1 below
> did not make the three build workflows load. Its guard comment spelled the expression
> delimiter out, which the loader reads anywhere in the file; master runs 47612910819,
> 47612910007 and 47612909178 had no job. The repair and two gates are that audit's F1.

Baseline: `f4bf01d9c907ef85e03bc81493a8e61364cc46b4` (master, the merge of PR #206,
which executed every chunk of [the 2026-12-06 audit](incomplete-feature-audit-2026-12-06.md)).
Branch `arena/4ca67595-sshboss`. This is a source-level audit of what is
incomplete *at this baseline*, a prioritized list of workable chunks, and the
record of executing them. Nothing here reopens a row the earlier audits closed.

Method: read the tree and the ledger, not the older documents' claims about
them; run every repository gate that runs without a Rust toolchain; read what
master's own workflows reported for the merge commit; and use the
`pull-request-checks` workflow as the only available Rust compiler. No physical
device, third-party server, real desktop session or independent reviewer exists
in this workspace, and nothing below claims their evidence.

## 1. What master said about the merge (read first)

The merge commit's three build workflows — Debian, Android and Windows —
**failed to start**: GitHub lists each run under its file path rather than its
`name:`, employed no job, and reports "This run likely failed because of a
workflow file issue". All three were green at the previous master commit, and
the two workflows the previous audit did not touch (X2Go, backup portability)
ran green on the same commit — so the committed lockfile and the `--locked`
pin build on master, and the C4/C8 Rust compiles there; only the three
guard-touched files are down. The cause is in the C2 epoch guard: its
`echo` interpolates `'${{SOURCE_DATE_EPOCH}}'`, which is GitHub Actions
*expression* syntax with an unknown named-value, so the file fails to load; and
its bash group is spelled `{{` … `}}`, which bash reads as a command named
`{{` and then runs the `echo` and `exit 1` unconditionally. The pinning case
retyped the guard as `{ …; }` and tested its own copy, so it proved the
spelling it had written rather than the one in the workflow. No product build
has been produced from master since the merge; the C8 Kotlin has therefore
still never been compiled. This is E1.

## 2. The chunk list, by priority

Each chunk is sized to be finishable with the evidence this workspace can
produce, or states exactly which outside validation it defers. "Verified"
means what ran here (Python/Node gates, `pull-request-checks` runs).

### E1 (P0) — The three build workflows load again, and a gate catches the class

**Why:** §1. The product's packages are not being built; the Android job that
would have compiled C8 never ran.

**Work:** fix the four guard sites (shell parameter expansion, a real brace
group); make the pinning case extract each workflow's *actual* step text and run
it under bash with a `git` shim that yields empty, zero, negative, non-numeric
and a real epoch, asserting the step's own exit status; add a dependency-free
workflow gate that refuses any `${{ … }}` whose first identifier is not a
documented context or function, any bare `{{`/`}}` token inside a `run:` block,
and any `run:` block `bash -n` rejects — wired into `check_repo_hygiene.py` so
the real-tree case runs in the PR workflow; record the failure in the
reproducible-build policy.

**Done when:** the four sites are repaired, the extracted-text case and the gate
pass locally, and the `pull-request-checks` run on this branch is green.

**Cannot prove here:** that GitHub loads the three files — only a push to
master exercises them (they carry secrets and artifacts and never run on a pull
request, by [the trigger pin](../tools/tests/test_workflow_triggers.py)). The
gate reproduces the loader's rule for the failure class that occurred; the
master runs after merge are the evidence.

### E2 (P1) — Same-session SFTP directory move by a no-replace server rename

**Why:** `remote_transfer_async` refuses every directory move that is not a
WebDAV `MOVE`: "Cross-server and non-WebDAV directory moves are unsupported"
(`lib.rs:2269`), and the local/remote route refuses "Remote directory moves"
(`lib.rs:6011`). SFTP has an atomic server-side rename, and
[safe-move-contract.md](safe-move-contract.md) lists this route as a refused
*extension* with the failure tests an extension must pass — not a scope
decision. The engine's `rename` prefers OpenSSH's `posix-rename`, which
*replaces* an existing destination atomically, so it is the wrong primitive for
a product whose rule is "moves require a new destination".

**Work:** a `rename_no_replace` session method (default: unsupported) whose SFTP
implementation asks `LSTAT` for the destination, refuses when it is there or
cannot be looked at, and sends only the v3 `SSH_FXP_RENAME` request — never
`posix-rename`; the move route queues it for a same-tab SFTP directory (with
the existing `accept_directory_move_risk` confirmation), refuses a destination
that exists before enqueueing, and keeps every other protocol's refusal; the
rename dialog uses the same primitive on SFTP. Proto cases drive the mock
server (whose RENAME replaces, like a careless server) to pin: success when the
destination is absent, refusal *before any rename request* when it is present,
and that no extension request is sent; service cases pin the preflight, the
job and the retained refusals. The contract's matrix, the ledger row
`gui.remote-transfer` and [transfer-safety.md](transfer-safety.md) say what the
route promises: one atomic server request, no copy, no delete, no overwrite.

**Done when:** the refusal is gone for SFTP, the cases above pass in the
`pull-request-checks` run, and the documents match.

**Cannot prove here:** a real server. OpenSSH's `sftp-server` answers a taken
directory destination with a failure, and a server that replaces regardless is
the residual risk the pre-check narrows to the window between `LSTAT` and
`RENAME`; no run here has talked to one.

### E3 (P2) — The ledger and triage say what C8 shipped

**Why:** `desktop.scheme-handlers` still reads as if Android deep links were
unimplemented ("Android deep links … remain unverified") and the triage row
still says "Development + evidence", while the manifest, the plugin and the
take command are in the tree with pinning tools cases. A reader of the ledger
cannot tell an implemented-but-undevice-tested feature from a missing one — the
same confusion C3 fixed for test counts.

**Work:** no code. Rewrite the row's notes and the triage text: implemented,
pinned by which cases, and what evidence remains (device, resolver, Android
job). Update [native-android-integration.md](native-android-integration.md)
where it says the same.

### E4 (P3) — Decisions recorded, no code

- **X11/Waypipe viewers over a jump host** (`lib.rs:12119`): the external
  viewer is launched through a direct connection; a jump would need an exec
  through the bastion or a second forward class. Design work with real X
  servers as evidence; below E2, not started.
- **Windows automation clients on a session-backed route**: the Windows runner
  has no protocol server, so the route would need new fixture infrastructure
  there; deferred.
- **Packaged Android smoke for site import/export and filter/sort**: the smoke
  can only run in master's Android job, which this workspace cannot trigger or
  read; deferred to the next device-backed session rather than shipped blind.
- **GSSAPI KEX, Android GSSAPI, delegation** and the **guarded-resume and
  granted-move refusals**: unchanged from the previous audit's C6/C7.

## 3. What no chunk here can schedule

Unchanged: physical Android devices and Keystore variants; third-party
DocumentsProviders; production/third-party protocol servers; real desktops,
file managers and compositors; Windows symlink privilege and console control;
a KDC/Active Directory; an independent delegation reviewer; and, until E1
lands on master, any product build at all.

## 4. Execution record

Each entry says what ran and what did not. "Ran" means in this workspace
(Python/Node gates) unless a workflow run is named.

### E1 — the three build workflows load again; the failure class is gated (done here)

The four sites now read `'${SOURCE_DATE_EPOCH}'` inside a real `{ …; }`
group. `test_build_version.py` extracts each workflow's actual step text and
runs it under `bash -e` with a `git` shim for an empty, zero, negative,
non-numeric and a real epoch (plus one run with the real `git`), asserting the
step's exit status and its message; the old case that retyped the guard is
gone. `check_repo_hygiene.py` gained `check_workflow_expressions` —
expression heads against the documented contexts and functions, no brace
words in bash blocks, `bash -n` per block, with the step's shell resolved from
the step, then the job's or workflow's defaults, then the runner — with five
cases; the real-tree hygiene case covers the six workflow files.
`test_repo_hygiene` (27), `test_build_version` (8) and `test_workflow_triggers`
ran green here. [reproducible-build-policy.md](reproducible-build-policy.md)
records the failure and the gate. **Not proven here:** that GitHub loads the
three files — the master runs after merge are that evidence, and the first
product build since `f4bf01d`.

### E2 — SFTP directory move by a no-replace server rename (done; loopback evidence only)

The refusal "Cross-server and non-WebDAV directory moves are unsupported" is
gone for its one protocol with an atomic rename and replaced by a narrower
one that names what is supported. `RemoteSession` gained `rename_no_replace`
(default unsupported); SFTP's implementation LSTATs the destination, refuses
a taken or unlookable one, and sends only the v3 `SSH_FXP_RENAME` — never
`posix-rename`, which replaces. The move route queues a `SessionMove` job for
a same-tab SFTP directory, refuses a taken destination with 409 and an
unlookable one with 400 before anything is queued, keeps the cross-server,
SCP and FTP refusals, and no longer asks the SFTP copy confirmation for it
(that gate moved into the per-item loop, so a file in the same selection
still gets it). The SFTP rename dialog sends the same request. The mock SFTP
server counts v3 and posix renames and now moves a directory with its
children, as the first run showed it did not.

Cases: `sftp_directory_move_renames_without_asking_the_server_to_replace`
(proto, against a mock whose rename *replaces*) pins the refusal before any
request, one v3 request and no extension, the children along, and the plain
rename using the extension for contrast;
`an_sftp_directory_moves_within_its_session_by_a_no_replace_server_rename`
(service) pins the route's refusals before enqueueing, the 409 and the 400,
a cancelled move sending nothing, the completed move, the other session
untouched and the dialog's request. [safe-move-contract.md](safe-move-contract.md)
gains the matrix row, the narrower refused row and a section on the first
extension under its state model; [transfer-safety.md](transfer-safety.md) and
ledger row `gui.remote-transfer` say what the route promises and name the
residual window. The first `pull-request-checks` run (47606917129) failed
only in the mock's fidelity, fixed in `709130a`; the run that followed is
recorded under Final state. **Not proven here:** any real server — OpenSSH
refuses a taken destination, a server that replaces an empty directory
regardless is the residual risk, and no run has asked one.

### E3 — the ledger says what C8 shipped (done, no code)

`desktop.scheme-handlers` names the manifest filter, the plugin staging, the
take command and the page review, cites the three cases that pin them under
`gui-cli`, `gui` and the new suite key `android-manifest`
(`tools/tests/test_android_application_id.py`, described for every platform
that runs the tools suite), and says what only a device can show; the triage
row is Evidence; [native-android-integration.md](native-android-integration.md)
gains the section the row pointed at. The parity checker and its 38 cases ran
green here with the regenerated inventory and plan.

### E4 — decisions recorded, no code (done)

The four deferrals in §2 stand as written. Nothing in the tree changed for
them, and none of them is a refusal this audit lifted or added.

### Final state

All local gates green at the final code commit: `check_upstream_parity.py`
(with the regenerated inventory and plan), `check_repo_hygiene.py` (including
the new workflow rule), `check_ci_test_execution.py`, `check_shared_frontend.py`,
`compile_translations.py --check`, `check_platform_conversion.py`,
`check_wayland_compatibility.py`, `python3 -m unittest discover -s
tools/tests` (427 cases) and `npm --prefix ui test` (164). The
`pull-request-checks` run 47609840797 on this branch is green end to end:
both cargo test invocations compiled and ran `--locked` against the committed
lockfile, the proto and service cases of E2 among them, and the parity ledger
and tools suites passed in the same run. Three earlier runs on this branch
failed and each failure is recorded under its chunk: 47606917129 (the mock
server's rename left children behind), 47607459957 (the proto case's own
request arithmetic), 47608133913 (the Rust step green, the inventory's line
anchors stale). What no run on this branch can show: that GitHub loads the
three repaired build workflows (they run only on master), the Kotlin and
android-gated Rust (the Android job), a real SFTP server, or a device — the
master runs after merge are that evidence, and the product builds they produce
are the first since `f4bf01d`.

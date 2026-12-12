# Verification audit

This is an audit of repository evidence at base commit `4e987a7`, not a claim
of universal interoperability or an independent security review. Fixture
coverage, a passing workflow and production deployment experience are
separate kinds of evidence. This audit does not change the project's
[transfer-safety](transfer-safety.md) warning.

## Evidence already present

| Area | Evidence and its scope |
| --- | --- |
| Frontend and Rust | The [PR workflow](../.github/workflows/pull-request-checks.yml) runs frontend typecheck and tests and workspace tests, with protocol and service tests using loopback fixtures. The eight jobs on [PR run 48974514908](https://github.com/unsubstantiation/SSHBoss/actions/runs/48974514908) passed at `dae057e`. This is the PR head, not this audit's modified tree. |
| Transfers | SFTP/SCP, FTP/FTPS, WebDAV and S3 have loopback integration tests in [`sshboss-proto/tests`](../crates/sshboss-proto/tests) and service-level tests. These exercise selected cases; they do not certify all server implementations or all failure sequences. |
| Linux Kerberos | The [Debian workflow](../.github/workflows/debian-build.yml) runs an isolated MIT KDC/OpenSSH harness; its [tests](../crates/sshboss-engine/tests/live_kerberos.rs) include authentication, delegation, expired credentials and fixture cross-realm cases. A controlled fixture is not production AD or general cross-realm validation. |
| X2Go | The [KDrive workflow](../.github/workflows/x2go-integration.yml) runs a real Ubuntu KDrive fixture. [Rendering notes](x2go-rendering.md) describe what it covers and distinguish it from end-to-end WebView and broader server compatibility. |
| Desktop | Debian and Windows workflows build and exercise packaged native applications. The [Debian portable build](debian.md) includes a headless unprivileged vault smoke, not proof of the cause of every desktop startup issue. Windows tests include vault, automation, Explorer and URL integration. |
| Android | The [Android workflow](../.github/workflows/android-build.yml) exercises packaged debug and signed-release APKs in emulators, including SAF, sharing and Keystore flows. An emulator or bundled test provider does not prove all third-party providers and receivers behave the same way. |
| Backup and recovery | The [cross-OS workflow](../.github/workflows/backup-portability.yml) tests backup interchange. The Debian workflow also runs selected process-death and recovery-boundary tests. These are targeted crash tests, not proof against every power-loss or filesystem behavior. |

## Subsequent master workflow result

The [Debian master run 48976414674](https://github.com/unsubstantiation/SSHBoss/actions/runs/48976414674)
at the audited base passed its Linux checks and unit tests, but failed the
Debian package job at “Exercise native session editing, backup, restore and
rekey”; the portable-build job was skipped as a consequence. The job annotations
report a timeout waiting for the second-instance vault lock refusal. The smoke expected the old `Cannot acquire container lock` text, while
`ContainerFile` now reports `The application vault is in use by another window
or process` for contention. The smoke assertion has been updated, but the fix
has not yet passed CI. This does not invalidate the earlier PR portable smoke,
but it does prevent treating the complete master Debian workflow as passing at
this commit. Windows, Android, KDrive, and cross-OS backup master workflows
succeeded at the same base.

## Remaining limitations and useful next evidence

- Record results for named real server versions and provider configurations,
  especially conditional writes, FTP rename behavior, interrupted transfers,
  and ambiguous completion. Avoid claiming that all providers have been tested.
- Continue to document actual application restrictions independently of tests:
  for example, GUI upload resume is refused and queue recovery is not durable.
- Validate X2Go with additional KDrive servers and a complete native WebView
  rendering path. NX3 is not implemented.
- Obtain independent security review and deployment-specific KDC validation
  before making enterprise Kerberos or delegation assurances; see the
  [review brief](gssapi-delegation-review.md).
- Distinguish emulated Android results from behavior on third-party document
  providers and share receivers. No physical-device test was added in this audit.
- Diagnose the reported Debian startup issue on an affected environment if
  evidence becomes available; the CI smoke alone does not establish its cause.

Tests establish behavior in the scenarios they exercise, not a blanket
production-readiness guarantee. Conversely, a missing external compatibility
result does not mean the corresponding implementation is absent or broken.

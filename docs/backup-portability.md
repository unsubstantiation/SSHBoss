# Backup portability and recovery boundaries

> **Development status:** The dialogs now use the shared category-document
> export/review/commit path. That path is not yet validated by a full workspace
> build or cross-device integration tests. Legacy account and explorer-command
> conversion, CLI path and service endpoint aliases have not been validated
> end to end. Some older tests and smoke tools still expect retired payloads
> and must be migrated before a full test run can pass. Do not rely on the new path for recovery until these gaps are
> resolved and verified. The format and test
> descriptions below document the previous implementation and historical CI
> evidence; they are not evidence for the new shared path.
>
> CLI backup export, review and import use the shared format. Import requires
> an explicit decisions file and the revision printed by `backup review`.
> This path has not yet passed the full workspace or cross-device tests.
> The old full and key/session service paths now alias the shared export,
> review and commit handlers. Import aliases require a reviewed revision and
> explicit choices; their retired request/response shapes are not supported.


## CLI reviewed restore

Set `SSHBOSS_BACKUP_PASSWORD` securely, then use `backup export <file>` or
`backup review <file>`. Review prints category names, item identities, change
kinds and a revision, but not credential values. Create a JSON decisions file
containing that `revision` and a `choices` object. Every included category
needs an action: `skip`, `replace`, or `merge`. A merge's `conflicts` object
must specify `keep_existing` or `use_imported` for each conflicting item.
Ordering categories can use `set_order` with an `items` array, or bookmark
ordering can use `set_orders` with `local`, `remote` and `both` arrays.
For example, for a backup containing only sessions:

```json
{"revision":"revision-from-review","choices":{"sessions":{"action":"merge","conflicts":{"prod":"keep_existing"}}}}
```

Then run `backup import <file> <decisions.json>`. Any change to the backup or
destination invalidates the revision; review again. Replace removes
items present only in the destination category. An absent category is left
alone. Close connections and finish background work before importing.

The **Backup and restore** screen offers a full application export or an
export of selected sessions and keys. Referenced credentials, matching host
keys and transfer presets accompany selected sessions; the optional key
checkbox also includes vault SSH keys not used by those sessions. The same
screen reviews and restores either kind of backup. Selective export does not
include unrelated application settings.

Keep backup passwords separately and test a restore before relying on a backup.
Full and selected key/session exports use the same encrypted category document;
they differ in which categories and items are included. The authenticated
header includes the exporting build name, a random salt and nonce. Import does
not require the same build name. Plaintext and old backup formats are not
supported by this path.

## Current limitations and publication

The shared export path stages external SSH keys, TLS files and CA-directory
certificates in memory and replaces their paths with managed references. It
converts file-based public-key pins to inline hashes. A selective export can
exclude an unrelated session with device-local paths. A restore may preserve
existing device-local references only on unchanged destination sessions;
imported or changed sessions must use portable references. These new paths have
not yet passed backend integration or cross-device tests.

The container backend publishes resolved state through a single protected
container update. The legacy backend uses an encrypted undo journal and
requires recovery after an interrupted restore. The new shared publication
paths have not yet passed the full integration and interruption test matrix.
A failed durability barrier can leave publication uncertain; unlock and
inspect the destination before retrying. Advisory locks do not exclude external
editors or older binaries that ignore them.

The historical evidence below concerns the previous formats and paths, not the
new shared implementation.

## Evidence and limits

* Linux host run [46334347784](https://github.com/unsubstantiation/SSHBoss/actions/runs/46334347784) passed service, engine and container-publication tests. A disposable loopback SFTP server accepted a generated private key after key/session export, import and restart in both directions between desktop container and legacy storage on Linux.
* Windows host run [46333569670](https://github.com/unsubstantiation/SSHBoss/actions/runs/46333569670) passed service, engine and container-publication tests, including legacy rollback/restart fixtures and desktop snapshot validation. One unrelated upload-cleanup fixture is Unix-only because it renames a directory containing an open file; other Windows cleanup-failure tests run.
* Run [46339159944](https://github.com/unsubstantiation/SSHBoss/actions/runs/46339159944) transferred disposable encrypted key/session backups between real Linux and Windows CI runners in **both directions**. Each destination rejected a wrong password and tampered file without changing its container, imported the backup, updated only the test server's ephemeral port, restarted, and used the restored private key to authenticate and list files on a disposable loopback SFTP server. This is real inter-OS authentication against a fixture, not a physical-device or third-party-server certification. The reproducible workflow is `.github/workflows/backup-portability.yml`; its test artifacts contain only an encrypted disposable backup and public key and expire after one day.
* Run [46343035451](https://github.com/unsubstantiation/SSHBoss/actions/runs/46343035451) additionally transferred full desktop backups between Linux and Windows in both directions, rejected wrong-password and tampered backups without changing the destination, restarted, and authenticated the restored key against the disposable loopback SFTP server. This remains a CI fixture rather than a third-party-server or physical-device result.
* The same run exercised packaged Android selective import and full restore with the app paused after observing both the undo journal and a newly published key, then force-stopped. Unlock recovery preserved the original sessions and vault key; full restore also removed new key files. A previous interruption exposed an unjournaled temporary-key orphan, addressed by exclusive creation of the journaled destination. The host publication regression passed on Linux and Windows in run [46344005320](https://github.com/unsubstantiation/SSHBoss/actions/runs/46344005320). These are process-death tests, not power-loss tests. Runs [46344005320](https://github.com/unsubstantiation/SSHBoss/actions/runs/46344005320) and [46358255208](https://github.com/unsubstantiation/SSHBoss/actions/runs/46358255208) reported that they never observed the full-restore interruption window, and the cause was the measurement rather than a restore that committed too fast: the harness started polling the device the moment it launched the import in the background, so one fixed poll budget also paid for the force-stop, the cold app start, the wait for the WebView socket, the vault unlock and the backup's own key derivation, and a loaded emulator spent it before the journal appeared. `tools/android_pause_during_restore.sh` now budgets for that restart, stops polling as soon as the journal has come and gone - a finished transaction, not a slow start - and names which of the three happened, so a red run can be understood without its log. `tools/tests/test_android_pause_during_restore.py` runs the same script against a stand-in data directory and process: it pauses only once a journal *and* a published key exist, a journal alone is not a window, a closed transaction is recognized in well under the budget, and the budget is asserted against the restart wait in the harness that starts it. Both transactions were then interrupted twice each on an emulator and every recovery assertion passed ([run 46368001482](https://github.com/unsubstantiation/SSHBoss/actions/runs/46368001482)). Fixing the budget exposed a second measurement bug in [run 46369934108](https://github.com/unsubstantiation/SSHBoss/actions/runs/46369934108): the watcher looked at the disk and only then looked the process up and stopped it, so a restore that committed inside that gap - three process spawns wide - was reported as an interrupted one, and the recovery phase was asked to recover a transaction that had already finished. The watcher now stops the application first, asks the kernel to confirm the stop, and reads the journal and the published key from a process that can no longer change them; a stop that turns out to be too early or too late is undone with `SIGCONT` and polling continues, and a `pidof` stub that removes the journal on the way to the process lookup makes that race a deterministic test. With both fixes in place the packaged Linux and Windows smokes, both policy suites and an Android run that interrupted each transaction twice all passed together ([run 46373659761](https://github.com/unsubstantiation/SSHBoss/actions/runs/46373659761)).
* The same run passed the packaged Android emulator's full smoke suite and its focused backup suite. The latter tests full restore and wrong-password/tamper refusal, a fresh Keystore-backed destination, selective import, restart and real loopback SFTP public-key authentication. It also force-stops the app after the selective-import journal appears, verifies the recovery gate and wrong-password refusal, and checks byte-for-byte original-session preservation after unlock. This is a real **process interruption**, not a device power-loss simulation. An earlier full-smoke run [46339008990](https://github.com/unsubstantiation/SSHBoss/actions/runs/46339008990) passed its backup phases but failed at the SAF picker when the emulator system stopped responding; the subsequent full run passed.

The host journal tests inject failure after session publication. The platform
publication test injects errors before and after container replacement; the
latter shows that an error can accompany a successfully published new snapshot.
These controlled failures do not prove every filesystem or power-loss behavior.
No physical Android device or real third-party server was tested.

# Backup portability

## Format and workflow

Full and selected backups use one encrypted portable category document. The GUI and CLI review the decrypted document against the destination, then commit only after the user chooses merge, replace or skip for each included category and resolves merge conflicts. Review is bound to the destination revision; if the destination changes, review again. An included empty category is distinct from an omitted category.

The service routes `/api/backup/export` and `/api/backup/portable-export` to the portable exporter; `/api/backup/review` produces the review and `/api/backup/commit` applies it. `/api/backup/import` is an alias for the reviewed commit and requires the review revision and explicit choices. The old confirm-and-replace request is not supported. Legacy engine file helpers remain for legacy vaults only and reject container-backed vaults.

CLI use:

1. Set `SSHBOSS_BACKUP_PASSWORD` securely and run `backup export <file>`.
2. Run `backup review <file>`, then create a decisions JSON with the displayed revision and a choice for every included category. Merge conflicts require `keep_existing` or `use_imported`; ordering categories also require their documented ordering fields.
3. Run `backup import <file> <decisions.json>`. Close remote connections and finish background work first.

Backups share the same encrypted format regardless of selected categories. Selected sessions include referenced SSH/TLS material and required related records. External key and certificate paths are materialized into the backup; destination-local references are retained only for unchanged sessions. Keep the backup password separately and test recovery from a copy.

## Publication and limits

Container vaults publish the resolved restore in one protected container update. Legacy vaults publish through an encrypted undo journal and require recovery if interrupted. If publication durability is uncertain, unlock and inspect the destination before retrying. Advisory locks do not protect against external writers that ignore them. Automated tests do not establish power-loss safety on every filesystem or certify physical Android devices or third-party servers.

The Cross-OS workflow passed its four Linux/Windows jobs at base commit `8634db2` ([run](https://github.com/unsubstantiation/SSHBoss/actions/runs/50466869054)). That is historical evidence for that commit, not validation of later changes. Check CI for the exact revision being evaluated.

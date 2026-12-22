# Backup portability

## Format and workflow

Full and selected backups use one encrypted portable category document. The GUI reviews the decrypted document against the destination, then commits only after the user chooses merge, replace or skip for each included category and resolves merge conflicts. Review is bound to the destination revision; if the destination changes, review again. An included empty category is distinct from an omitted category.

The service routes `/api/backup/export` and `/api/backup/portable-export` to the portable exporter; `/api/backup/review` produces the review and `/api/backup/commit` applies it. `/api/backup/import` is an alias for the reviewed commit and requires the review revision and explicit choices. The old confirm-and-replace request is not supported. Legacy engine file helpers remain for legacy vaults only and reject container-backed vaults. Backups are created and restored from the GUI; there is no separate backup command-line tool.

Backups share the same encrypted format regardless of selected categories. Selected sessions include referenced SSH/TLS material and required related records. External key and certificate paths are materialized into the backup; destination-local references are retained only for unchanged sessions. Keep the backup password separately and test recovery from a copy.

## Publication and limits

Container vaults publish the resolved restore in one protected container update. Legacy vaults publish through an encrypted undo journal and require recovery if interrupted. If publication durability is uncertain, unlock and inspect the destination before retrying. Advisory locks do not protect against external writers that ignore them. Automated tests do not establish power-loss safety on every filesystem or certify physical Android devices or third-party servers.

Check CI for the exact revision being evaluated; a passing run validates only that revision.

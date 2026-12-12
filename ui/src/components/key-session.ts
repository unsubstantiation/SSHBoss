/**
 * Portable encrypted SSH key & session interchange dialog controller.
 *
 * Replaces the retired standalone `source/gui/web/key-session.js` script so the
 * Commander UI shares a single typed TypeScript bundle (`SSHBossCore`).
 * Import scan state remains private inside each controller closure while
 * exposing only the eight dialog actions bound by `index.html`.
 */

export interface KeySessionElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  files?: ArrayLike<Blob & { size: number }> | null;
  classList: {
    contains(token: string): boolean;
  };
  appendChild(child: Node): Node;
}

export interface KeySessionRowEntry {
  name: string;
  subline?: string;
  protocol?: string;
  has_password?: boolean;
  export_has_password?: boolean;
  has_key_passphrase?: boolean;
  export_has_key_passphrase?: boolean;
  has_ssh_key?: boolean;
  export_has_ssh_key?: boolean;
  exists_in_store?: boolean;
}

export interface KeySessionStateLike {
  sessions?: KeySessionRowEntry[];
  local?: {
    path?: string;
  };
}

export interface KeySessionDeps {
  $(id: string): KeySessionElementLike;
  t(key: string, params?: Record<string, unknown>): string;
  state: KeySessionStateLike;
  openModal(id: string): void;
  apiPost<T = Record<string, unknown>>(
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T>;
  loadLocal(path: string): Promise<unknown>;
  loadSessions(): Promise<unknown>;
  refreshImportedSite(names: string[]): void;
  refreshSshKeyVaultPicker(): Promise<unknown>;
  readFileAsArrayBuffer(file: Blob): Promise<ArrayBuffer>;
  bytesToBase64(bytes: Uint8Array): string;
  doc?: Document;
  confirmDialog?: (message: string) => boolean;
}

interface SummarizeSessionsResponse {
  sessions?: KeySessionRowEntry[];
}

interface ExportKeySessionResponse {
  success?: boolean;
  error?: string;
  saved_path?: string;
  data_base64?: string;
  filename?: string;
  entry_count?: number;
}

interface InspectBackupResponse {
  encrypted?: boolean;
}

interface ScanKeySessionResponse {
  success?: boolean;
  error?: string;
  fingerprint?: string;
  vault_key_count?: number;
  entry_count?: number;
  ignored_entries?: number;
  entries?: KeySessionRowEntry[];
}

interface ImportKeySessionResponse {
  success?: boolean;
  error?: string;
  imported?: number;
  skipped_existing?: number;
  ignored_entries?: number;
}

interface KeyImportScanState {
  base64: string;
  fingerprint: string;
  vaultKeyCount: number;
}

export interface KeySessionController {
  openKeySessionExport(): Promise<void>;
  exportKeySession(): Promise<void>;
  setKeyExportSelection(checked: boolean): void;
  openKeySessionImport(): Promise<void>;
  importKeySession(): Promise<void>;
  setKeyImportSelection(checked: boolean): void;
  keyImportFileChanged(): void;
  scanKeySessionBackup(): Promise<void>;
}

function formatThrownMessage(err: unknown): string {
  if (err && typeof err === 'object' && 'message' in err) {
    const msg = (err as { message?: unknown }).message;
    if (msg) {
      return String(msg);
    }
  }
  return String(err);
}

export function createKeySessionController(deps: KeySessionDeps): KeySessionController {
  const {
    $,
    t,
    state,
    openModal,
    apiPost,
    loadLocal,
    loadSessions,
    refreshImportedSite,
    refreshSshKeyVaultPicker,
    readFileAsArrayBuffer,
    bytesToBase64,
  } = deps;
  const doc = (): Document => deps.doc ?? document;
  const confirmUser = (message: string): boolean => {
    if (deps.confirmDialog) {
      return deps.confirmDialog(message);
    }
    return typeof confirm === 'function' ? confirm(message) : false;
  };

  function renderKeySessionRows(
    list: KeySessionElementLike,
    entries: KeySessionRowEntry[],
    emptyText: string,
  ): void {
    list.innerHTML = '';
    const d = doc();
    if (!entries.length) {
      const row = d.createElement('div');
      row.className = 'hint';
      row.textContent = emptyText;
      list.appendChild(row);
      return;
    }
    for (const entry of entries) {
      const row = d.createElement('label');
      row.className = 'site-item';
      row.style.cursor = 'pointer';
      const box = d.createElement('input');
      box.type = 'checkbox';
      box.checked = true;
      box.dataset.name = entry.name;
      row.appendChild(box);
      const label = d.createElement('span');
      label.textContent = entry.name;
      row.appendChild(label);
      const detail = d.createElement('span');
      detail.className = 'hint';
      detail.style.marginLeft = 'auto';
      const bits = [entry.subline || entry.protocol || 'sftp'];
      if (entry.has_password) {
        bits.push(t('Password'));
      }
      if (entry.has_key_passphrase) {
        bits.push(t('Key password'));
      }
      if (entry.has_ssh_key) {
        bits.push(t('SSH key'));
      }
      if (entry.exists_in_store) {
        bits.push(t('Already saved'));
      }
      detail.textContent = bits.join(' · ');
      row.appendChild(detail);
      list.appendChild(row);
    }
  }

  function tickedNames(selector: string): string[] {
    return Array.from(
      doc().querySelectorAll<HTMLInputElement>(`${selector} input[type="checkbox"]:checked`),
    ).map((box) => box.dataset.name || '');
  }

  function setKeyExportSelection(checked: boolean): void {
    doc()
      .querySelectorAll<HTMLInputElement>('#keyExportList input[type="checkbox"]')
      .forEach((box) => {
        box.checked = checked;
      });
  }

  function setKeyImportSelection(checked: boolean): void {
    doc()
      .querySelectorAll<HTMLInputElement>('#keyImportList input[type="checkbox"]')
      .forEach((box) => {
        box.checked = checked;
      });
  }

  let keyImportScanState: KeyImportScanState = {
    base64: '',
    fingerprint: '',
    vaultKeyCount: 0,
  };

  async function openKeySessionExport(): Promise<void> {
    $('keyExportStatus').textContent = '';
    $('keyExportPassword').value = '';
    $('keyExportPasswordConfirm').value = '';
    $('keyExportIncludeVaultKeys').checked = true;
    const list = $('keyExportList');
    list.innerHTML = '';
    openModal('keySessionExportModal');
    await loadSessions();
    const summary = await apiPost<SummarizeSessionsResponse>('/api/vault/summarize-sessions', {
      sessions: state.sessions || [],
    });
    const sessions =
      summary && Array.isArray(summary.sessions) ? summary.sessions : state.sessions || [];
    const entries: KeySessionRowEntry[] = sessions.map((site) => ({
      name: site.name,
      subline: site.subline,
      protocol: site.protocol,
      has_password: Boolean(site.export_has_password ?? site.has_password),
      has_key_passphrase: Boolean(site.export_has_key_passphrase ?? site.has_key_passphrase),
      has_ssh_key: Boolean(site.export_has_ssh_key ?? site.has_ssh_key),
    }));
    renderKeySessionRows(list, entries, t('There are no saved sessions to export.'));
  }

  async function exportKeySession(): Promise<void> {
    const password = $('keyExportPassword').value;
    if (Array.from(password).length < 8 || password.length > 1024) {
      $('keyExportStatus').textContent = t('Password must be at least 8 characters and at most 1024 UTF-16 units.');
      return;
    }
    if (password !== $('keyExportPasswordConfirm').value) {
      $('keyExportStatus').textContent = t('The backup passwords do not match.');
      return;
    }
    const names = tickedNames('#keyExportList');
    const includeVaultKeys = $('keyExportIncludeVaultKeys').checked;
    if (!names.length && !includeVaultKeys) {
      $('keyExportStatus').textContent = t('Select at least one session to export.');
      return;
    }
    $('keyExportStatus').textContent = t('Exporting…');
    try {
      const data = await apiPost<ExportKeySessionResponse>('/api/vault/export', {
        password,
        plain_text: false,
        sessions: names,
        include_vault_keys: includeVaultKeys,
        save_dir: (state.local && state.local.path) || '',
      });
      if (!data || !data.success) {
        $('keyExportStatus').textContent = (data && data.error) || t('Export failed');
        return;
      }
      if (data.saved_path) {
        if (state.local && state.local.path) {
          await loadLocal(state.local.path);
        }
      } else {
        const raw = atob(data.data_base64 || '');
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) {
          bytes[i] = raw.charCodeAt(i);
        }
        const objectUrl = URL.createObjectURL(
          new Blob([bytes], { type: 'application/octet-stream' }),
        );
        bytes.fill(0);
        const d = doc();
        const link = d.createElement('a');
        link.href = objectUrl;
        link.download = data.filename || '';
        d.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      }
      $('keyExportStatus').textContent = t(
        'Encrypted export written: {filename} ({count} entries).',
        { filename: data.filename, count: data.entry_count },
      );
      $('keyExportPassword').value = '';
      $('keyExportPasswordConfirm').value = '';
    } catch (e) {
      $('keyExportStatus').textContent = String(e);
    }
  }

  function keyImportFileChanged(): void {
    keyImportScanState = { base64: '', fingerprint: '', vaultKeyCount: 0 };
    $('keyImportStatus').textContent = '';
    $('keyImportList').innerHTML = '';
    $('keyImportVaultKeys').textContent = '';
  }

  async function readKeyImportBackup(): Promise<{ bytes: Uint8Array; base64: string }> {
    const files = $('keyImportFile').files;
    const file = files && files[0];
    if (!file) {
      throw new Error(t('Choose a key/session backup file first.'));
    }
    if (file.size > 16 * 1024 * 1024) {
      throw new Error(t('Key/Session backups are limited to 16 MiB.'));
    }
    const bytes = new Uint8Array(await readFileAsArrayBuffer(file));
    return { bytes, base64: bytesToBase64(bytes) };
  }

  async function scanKeySessionBackup(): Promise<void> {
    const password = $('keyImportPassword').value;
    keyImportScanState = { base64: '', fingerprint: '', vaultKeyCount: 0 };
    $('keyImportStatus').textContent = t('Reading...');
    $('keyImportList').innerHTML = '';
    $('keyImportVaultKeys').textContent = '';
    try {
      const { bytes, base64 } = await readKeyImportBackup();
      bytes.fill(0);
      if (!password) {
        const inspected = await apiPost<InspectBackupResponse>('/api/vault/inspect-backup', {
          data_base64: base64,
        });
        if (inspected && inspected.encrypted) {
          $('keyImportStatus').textContent = t(
            'This is an encrypted backup. Enter its password, then choose Read backup.',
          );
          return;
        }
      }
      const data = await apiPost<ScanKeySessionResponse>('/api/vault/scan', {
        password,
        data_base64: base64,
      });
      if (!data || !data.success) {
        $('keyImportStatus').textContent =
          (data && data.error) || t('The backup could not be read.');
        return;
      }
      keyImportScanState = {
        base64,
        fingerprint: data.fingerprint || '',
        vaultKeyCount: data.vault_key_count || 0,
      };
      $('keyImportVaultKeys').textContent = t('Vault SSH keys in backup: {count}', {
        count: keyImportScanState.vaultKeyCount,
      });
      const total = data.entry_count || 0;
      const ignored = data.ignored_entries || 0;
      $('keyImportStatus').textContent = ignored
        ? t(
            'Found {count} session(s) in the backup; {ignored} unsupported entries were ignored.',
            { count: total, ignored },
          )
        : t('Found {count} session(s) in the backup.', { count: total });
      renderKeySessionRows(
        $('keyImportList'),
        data.entries || [],
        t('The backup contains no SSHBoss sessions.'),
      );
    } catch (e) {
      $('keyImportStatus').textContent = formatThrownMessage(e);
    }
  }

  async function openKeySessionImport(): Promise<void> {
    keyImportScanState = { base64: '', fingerprint: '', vaultKeyCount: 0 };
    $('keyImportStatus').textContent = '';
    $('keyImportPassword').value = '';
    $('keyImportFile').value = '';
    $('keyImportReplace').checked = false;
    $('keyImportList').innerHTML = '';
    $('keyImportVaultKeys').textContent = '';
    openModal('keySessionImportModal');
  }

  async function importKeySession(): Promise<void> {
    const files = $('keyImportFile').files;
    const file = files && files[0];
    if (!file) {
      $('keyImportStatus').textContent = t('Choose a key/session backup file first.');
      return;
    }
    const password = $('keyImportPassword').value;
    const names = tickedNames('#keyImportList');
    if (!names.length && !keyImportScanState.vaultKeyCount) {
      $('keyImportStatus').textContent = t('Select at least one session to import.');
      return;
    }
    const replace = $('keyImportReplace').checked;
    if (replace && !confirmUser(t('Sessions whose names match will be overwritten. Continue?'))) {
      return;
    }
    $('keyImportStatus').textContent = t('Importing…');
    try {
      const { bytes, base64 } = await readKeyImportBackup();
      bytes.fill(0);
      if (!keyImportScanState.base64) {
        $('keyImportStatus').textContent = t('Read the backup before importing.');
        return;
      }
      if (base64 !== keyImportScanState.base64) {
        $('keyImportStatus').textContent = t(
          'The selected backup file changed since it was read. Read the backup again before importing.',
        );
        return;
      }
      const payload: Record<string, unknown> = {
        password,
        data_base64: base64,
        replace,
        sessions: names,
      };
      if (keyImportScanState.fingerprint) {
        payload.fingerprint = keyImportScanState.fingerprint;
      }
      const data = await apiPost<ImportKeySessionResponse>('/api/vault/import', payload);
      if (!data || !data.success) {
        $('keyImportStatus').textContent = (data && data.error) || t('Import failed');
        return;
      }
      const restoredVaultKeys = keyImportScanState.vaultKeyCount;
      keyImportScanState = { base64: '', fingerprint: '', vaultKeyCount: 0 };
      $('keyImportVaultKeys').textContent = '';
      $('keyImportStatus').textContent = t(
        'Imported {count} session(s); skipped {skipped} existing and ignored {ignored} unsupported entries.',
        {
          count: data.imported,
          skipped: data.skipped_existing,
          ignored: data.ignored_entries,
        },
      );
      $('keyImportPassword').value = '';
      $('keyImportFile').value = '';
      await loadSessions();
      if (replace && (data.imported || 0) > 0) refreshImportedSite(names);
      if (
        ((data.imported || 0) > 0 || restoredVaultKeys > 0) &&
        $('sshKeyVaultModal').classList.contains('open')
      ) {
        await refreshSshKeyVaultPicker();
      }
    } catch (e) {
      $('keyImportStatus').textContent = formatThrownMessage(e);
    }
  }

  return {
    openKeySessionExport,
    exportKeySession,
    setKeyExportSelection,
    openKeySessionImport,
    importKeySession,
    setKeyImportSelection,
    keyImportFileChanged,
    scanKeySessionBackup,
  };
}

export const SSHBossKeySession = {
  create: createKeySessionController,
};

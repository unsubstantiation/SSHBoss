import { createPortableBackupImport } from './portable-backup-import.js';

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
  refreshPortableRestore?(): Promise<unknown>;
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

  function renderKeySessionRows(
    list: KeySessionElementLike,
    entries: KeySessionRowEntry[],
    emptyText: string,
    chooseConflicts = false,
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
      if (chooseConflicts && entry.exists_in_store) {
        const choice = d.createElement('select');
        choice.className = 'input-field';
        choice.dataset.conflictName = entry.name;
        choice.setAttribute('aria-label', t('Choose what to do with {name}', { name: entry.name }));
        for (const [value, text] of [['', t('Choose…')], ['keep', t('Keep existing')], ['import', t('Use imported')]] as [string, string][]) {
          const option = d.createElement('option');
          option.value = value;
          option.textContent = text;
          choice.appendChild(option);
        }
        row.appendChild(choice);
      }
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

  let importReview: ReturnType<typeof createPortableBackupImport> | null = null;
  function reviewController(): ReturnType<typeof createPortableBackupImport> {
    if (!importReview) {
      const container = doc().getElementById('keyImportList');
      if (!container) throw new Error(t('Backup review is unavailable.'));
      importReview = createPortableBackupImport({ container, t, apiPost });
    }
    return importReview;
  }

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
      const data = await apiPost<ExportKeySessionResponse>('/api/backup/portable-export', {
        selective: true,
        password,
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
        'Encrypted export written: {filename}.',
        { filename: data.filename },
      );
      $('keyExportPassword').value = '';
      $('keyExportPasswordConfirm').value = '';
    } catch (e) {
      $('keyExportStatus').textContent = String(e);
    }
  }

  function keyImportFileChanged(): void {
    importReview?.clear();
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
    if (file.size > 16 * 1024 * 1024 + 128) {
      throw new Error(t('Key/Session backups are limited to 16 MiB.'));
    }
    const bytes = new Uint8Array(await readFileAsArrayBuffer(file));
    if ($('keyImportFile').files?.[0] !== file) {
      bytes.fill(0);
      throw new Error(t('The selected backup file changed. Read the backup again.'));
    }
    return { bytes, base64: bytesToBase64(bytes) };
  }

  async function scanKeySessionBackup(): Promise<void> {
    const password = $('keyImportPassword').value;
    importReview?.clear();
    $('keyImportStatus').textContent = t('Reading...');
    try {
      if (Array.from(password).length < 8 || password.length > 1024) {
        throw new Error(t('Password must be at least 8 characters and at most 1024 UTF-16 units.'));
      }
      const { bytes, base64 } = await readKeyImportBackup();
      bytes.fill(0);
      await reviewController().review(base64, password);
      $('keyImportStatus').textContent = t('Choose an action for each included category and resolve each conflict.');
    } catch (e) {
      $('keyImportStatus').textContent = formatThrownMessage(e);
    }
  }

  async function openKeySessionImport(): Promise<void> {
    importReview?.clear();
    $('keyImportStatus').textContent = '';
    $('keyImportPassword').value = '';
    $('keyImportFile').value = '';
    $('keyImportList').innerHTML = '';
    $('keyImportVaultKeys').textContent = '';
    openModal('keySessionImportModal');
  }

  async function importKeySession(): Promise<void> {
    const password = $('keyImportPassword').value;
    $('keyImportStatus').textContent = t('Importing…');
    try {
      const { bytes, base64 } = await readKeyImportBackup();
      bytes.fill(0);
      const affectedSessions = await reviewController().commit(base64, password);
      $('keyImportStatus').textContent = t('Backup restored.');
      $('keyImportPassword').value = '';
      $('keyImportFile').value = '';
      if (deps.refreshPortableRestore) await deps.refreshPortableRestore();
      else await loadSessions();
      refreshImportedSite(affectedSessions);
      if ($('sshKeyVaultModal').classList.contains('open')) await refreshSshKeyVaultPicker();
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

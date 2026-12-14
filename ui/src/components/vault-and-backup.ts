import { createPortableBackupImport } from './portable-backup-import.js';

/**
 * Local vault password rotation and encrypted full-configuration backup/restore controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface VaultBackupElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  textContent: string | null;
  files?: FileList | null;
  focus(): void;
}

export interface VaultBackupDeps {
  $(id: string): VaultBackupElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: { local?: { path?: string }; remote?: { path?: string }; sessions?: { name: string }[] };
  openModal(id: string): void;
  closeModal(id: string): void;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  requireLocalVaultUnlock(): Promise<unknown>;
  loadTransferSettings(): Promise<unknown>;
  loadSessions(): Promise<unknown>;
  loadWorkspaces(): Promise<unknown>;
  loadCustomCommands(): Promise<unknown>;
  refreshStatus(): Promise<unknown>;
  loadLocal(path: string): Promise<unknown>;
  loadRemote(path: string): Promise<unknown>;
  refreshQueue(): Promise<unknown>;
  refreshImportedSite?(names: string[]): void;
  refreshSshKeyVaultPicker?(): Promise<unknown>;
  doc?: Document;
  confirmFn?(message: string): boolean;
}

interface BackupApiResponse {
  success?: boolean;
  error?: unknown;
  saved_path?: string;
  data_base64?: string;
  filename?: string;
}

export function createVaultAndBackupController(deps: VaultBackupDeps) {
  const {
    $, t, state, openModal, closeModal, apiPost,
    requireLocalVaultUnlock, loadTransferSettings, loadSessions,
    loadWorkspaces, loadCustomCommands, refreshStatus,
    loadLocal, loadRemote, refreshQueue,
  } = deps;
  const getDoc = (): Document => deps.doc ?? document;

  function readFileAsArrayBuffer(file: Blob): Promise<ArrayBuffer> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error(t('The file could not be read.')));
      reader.onload = () => resolve(reader.result as ArrayBuffer);
      reader.readAsArrayBuffer(file);
    });
  }

  function bytesToBase64(buffer: ArrayBuffer | Uint8Array): string {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let binary = '';
    const chunk = 0x4000;
    for (let offset = 0; offset < bytes.length; offset += chunk) {
      binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + chunk, bytes.length)));
    }
    return btoa(binary);
  }

  interface RecoveryStage { name: string; status: 'duplicate' | 'divergent' | 'unreadable' }

  async function inspectVaultStages(): Promise<void> {
    const d = getDoc();
    const list = d.getElementById('vaultStageList');
    const status = d.getElementById('vaultStageStatus');
    if (!list || !status) return;
    list.replaceChildren();
    status.textContent = t('Inspecting encrypted stages…');
    try {
      const result = await apiPost<{ success?: boolean; error?: unknown; stages?: RecoveryStage[] }>('/api/vault/stages/inspect', {});
      if (!result.success) {
        status.textContent = result.error ? String(result.error) : t('Could not inspect recovery stages.');
        return;
      }
      const stages = result.stages || [];
      status.textContent = stages.length ? '' : t('No recognized recovery stages were found.');
      for (const stage of stages) {
        const row = d.createElement('div');
        row.className = 'form-row';
        const text = d.createElement('span');
        const description = stage.status === 'duplicate'
          ? t('Authenticated duplicate of the current vault.')
          : stage.status === 'divergent'
            ? t('Different authenticated contents; retain for manual recovery.')
            : t('Unreadable or not authenticated with this vault; retain for manual recovery.');
        text.textContent = stage.name + ' — ' + description;
        row.appendChild(text);
        if (stage.status === 'duplicate') {
          const button = d.createElement('button');
          button.type = 'button';
          button.className = 'btn tiny';
          button.textContent = t('Remove duplicate');
          button.addEventListener('click', async () => {
            const message = t('Remove this authenticated duplicate stage? This cannot be undone. Divergent and unreadable stages will be retained.\n\n{name}', { name: stage.name });
            const confirmed = deps.confirmFn ? deps.confirmFn(message) : confirm(message);
            if (!confirmed) return;
            button.disabled = true;
            try {
              const removed = await apiPost<{ success?: boolean; error?: unknown }>('/api/vault/stages/remove', { name: stage.name, confirm: true });
              if (!removed.success) {
                status.textContent = removed.error ? String(removed.error) : t('Could not remove this stage.');
                button.disabled = false;
                return;
              }
              await inspectVaultStages();
            } catch (error) {
              status.textContent = error instanceof Error ? error.message : String(error);
              button.disabled = false;
            }
          });
          row.appendChild(button);
        }
        list.appendChild(row);
      }
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : String(error);
    }
  }

  async function openVaultStageRecovery(): Promise<void> {
    openModal('vaultStageModal');
    await inspectVaultStages();
  }

  function clearVaultPasswordChange(): void {
    for (const id of ['vaultCurrentPassword', 'vaultNewPassword', 'vaultNewPasswordConfirm']) {
      const el = $(id);
      if (el) el.value = '';
    }
  }

  function openVaultPasswordChange(): void {
    clearVaultPasswordChange();
    const status = $('vaultChangeStatus');
    if (status) status.textContent = '';
    openModal('vaultPasswordChangeModal');
    $('vaultCurrentPassword')?.focus();
  }

  function closeVaultPasswordChange(): void {
    clearVaultPasswordChange();
    closeModal('vaultPasswordChangeModal');
  }

  async function changeVaultPassword(): Promise<void> {
    const current = $('vaultCurrentPassword')?.value ?? '';
    const next = $('vaultNewPassword')?.value ?? '';
    const confirmVal = $('vaultNewPasswordConfirm')?.value ?? '';
    const status = $('vaultChangeStatus');
    if (next !== confirmVal) {
      if (status) status.textContent = t('The passwords do not match.');
      return;
    }
    if (Array.from(next).length < 8 || next.length > 1024) {
      if (status) status.textContent = t('Password must be at least 8 characters and at most 1024 UTF-16 units.');
      return;
    }
    const submitBtn = $('vaultChangeSubmit');
    if (submitBtn) submitBtn.disabled = true;
    try {
      const result = await apiPost<BackupApiResponse>('/api/vault/change-password', {
        current_password: current,
        new_password: next,
      });
      if (!result || !result.success) {
        if (status) {
          status.textContent = result && result.error ? String(result.error) : t('Could not change vault password.');
        }
        clearVaultPasswordChange();
        await requireLocalVaultUnlock();
      } else if (status) {
        status.textContent = t('Vault password changed.');
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      if (status) status.textContent = msg;
    } finally {
      clearVaultPasswordChange();
      if (submitBtn) submitBtn.disabled = false;
    }
  }

  let fullReview: ReturnType<typeof createPortableBackupImport> | null = null;
  function backupReview(): ReturnType<typeof createPortableBackupImport> {
    if (!fullReview) {
      const container = getDoc().getElementById('fullBackupReview');
      if (!container) throw new Error(t('Backup review is unavailable.'));
      fullReview = createPortableBackupImport({ container, t, apiPost });
    }
    return fullReview;
  }

  let selectionGeneration = 0;
  let selectionReady = false;

  async function loadBackupSelection(): Promise<void> {
    const d = getDoc();
    const list = d.getElementById('backupSessionList');
    const keyList = d.getElementById('backupKeyList');
    const status = $('fullBackupStatus');
    const generation = ++selectionGeneration;
    selectionReady = false;
    const exportButton = $('fullBackupExport');
    if (exportButton) exportButton.disabled = true;
    list?.replaceChildren(); keyList?.replaceChildren();
    if (status) status.textContent = t('Loading sessions…');
    try {
      const [sessionResponse, response] = await Promise.all([
        deps.apiGet<{ sessions?: Array<{ name: string }> }>('/api/sessions'), deps.apiGet<{ success?: boolean; error?: unknown; keys?: Array<{ reference?: string; label?: string }> }>('/api/vault/keys'),
      ]);
      if (generation !== selectionGeneration) return;
      if (!Array.isArray(sessionResponse?.sessions)) throw new Error(t('Could not load sessions.'));
      if (!response?.success || !Array.isArray(response.keys)) throw new Error(String(response?.error || t('Could not load SSH keys from the vault.')));
      const add = (parent: HTMLElement | null, name: string, value: string): void => {
        if (!parent) return;
        const label = d.createElement('label'); label.className = 'site-item';
        const box = d.createElement('input'); box.type = 'checkbox'; box.checked = true; box.dataset.name = value;
        const text = d.createElement('span'); text.textContent = name;
        label.append(box, text); parent.appendChild(label);
      };
      for (const site of sessionResponse.sessions) {
        if (!site || typeof site.name !== 'string' || !site.name) throw new Error(t('Could not load sessions.'));
        add(list, site.name, site.name);
      }
      for (const key of response.keys) {
        if (typeof key.reference !== 'string' || !/^vaultkey:\/\/[0-9a-f]{32}$/i.test(key.reference)) throw new Error(t('Could not load SSH keys from the vault.'));
        add(keyList, key.label || key.reference, key.reference.slice('vaultkey://'.length).toLowerCase());
      }
      if (list && !list.childElementCount) list.textContent = t('There are no saved sessions to export.');
      if (keyList && !keyList.childElementCount) keyList.textContent = t('No SSH keys are stored in the vault.');
      selectionReady = true;
      if (exportButton) exportButton.disabled = false;
      if (status) status.textContent = '';
    } catch (error) {
      if (generation === selectionGeneration && status) status.textContent = error instanceof Error ? error.message : String(error);
    }
  }

  function setBackupSessionSelection(checked: boolean): void {
    getDoc().querySelectorAll<HTMLInputElement>('#backupSessionList input[type="checkbox"]').forEach(box => { box.checked = checked; });
  }
  function setBackupKeySelection(checked: boolean): void {
    getDoc().querySelectorAll<HTMLInputElement>('#backupKeyList input[type="checkbox"]').forEach(box => { box.checked = checked; });
  }

  function closeFullBackup(): void {
    selectionGeneration++;
    selectionReady = false;
    fullReview?.clear();
    const pw = $('fullBackupPassword');
    const cf = $('fullBackupConfirm');
    const fl = $('fullBackupFile');
    const rp = $('fullBackupConfirmReplace');
    if (pw) pw.value = '';
    if (cf) cf.value = '';
    if (fl) fl.value = '';
    if (rp) rp.checked = false;
    closeModal('fullBackupModal');
  }

  function openFullBackup(): void {
    fullReview?.clear();
    const pw = $('fullBackupPassword');
    const cf = $('fullBackupConfirm');
    const fl = $('fullBackupFile');
    const rp = $('fullBackupConfirmReplace');
    const st = $('fullBackupStatus');
    if (pw) pw.value = '';
    if (cf) cf.value = '';
    if (fl) fl.value = '';
    if (rp) rp.checked = false;
    if (st) st.textContent = '';
    getDoc().querySelectorAll<HTMLInputElement>('[data-backup-category]').forEach(box => { box.checked = true; });
    void loadBackupSelection();
    openModal('fullBackupModal');
  }

  async function backupFile(): Promise<{ file: File; base64: string }> {
    const file = $('fullBackupFile')?.files?.[0];
    if (!file) throw new Error(t('Choose a backup file first.'));
    if (file.size > 16 * 1024 * 1024 + 128) throw new Error(t('Backups are limited to 16 MiB in the GUI.'));
    const bytes = new Uint8Array(await readFileAsArrayBuffer(file));
    try { return { file, base64: bytesToBase64(bytes) }; } finally { bytes.fill(0); }
  }

  function fullBackupFileChanged(): void {
    fullReview?.clear();
    const status = $('fullBackupStatus');
    if (status) status.textContent = '';
  }

  async function reviewFullBackup(): Promise<void> {
    const status = $('fullBackupStatus');
    fullReview?.clear();
    try {
      const password = $('fullBackupPassword')?.value ?? '';
      if (Array.from(password).length < 8 || password.length > 1024) throw new Error(t('Password must be at least 8 characters and at most 1024 UTF-16 units.'));
      const { file, base64 } = await backupFile();
      if ($('fullBackupFile')?.files?.[0] !== file) throw new Error(t('The selected backup file changed. Read the backup again.'));
      await backupReview().review(base64, password);
      if (status) status.textContent = t('Choose an action for each included category and resolve each conflict.');
    } catch (error) {
      if (status) status.textContent = error instanceof Error ? error.message : String(error);
    }
  }

  async function importFullBackup(): Promise<void> {
    const status = $('fullBackupStatus');
    const exportBtn = $('fullBackupExport');
    const importBtn = $('fullBackupImport');
    if (exportBtn) exportBtn.disabled = true;
    if (importBtn) importBtn.disabled = true;
    try {
      const { file, base64 } = await backupFile();
      if ($('fullBackupFile')?.files?.[0] !== file) throw new Error(t('The selected backup file changed. Read the backup again.'));
      const affectedSessions = await backupReview().commit(base64, $('fullBackupPassword')?.value ?? '');
      const fileEl = $('fullBackupFile');
      if (fileEl) fileEl.value = '';
      const pw = $('fullBackupPassword');
      if (pw) pw.value = '';
      await loadTransferSettings();
      await loadSessions();
      deps.refreshImportedSite?.(affectedSessions);
      if (getDoc().getElementById('sshKeyVaultModal')?.classList.contains('open')) await deps.refreshSshKeyVaultPicker?.();
      await loadWorkspaces();
      await loadCustomCommands();
      await refreshStatus();
      await loadRemote((state.remote && state.remote.path) || '/');
      await refreshQueue();
      if (status) status.textContent = t('Backup restored.');
    } catch (error) {
      if (status) status.textContent = error instanceof Error ? error.message : String(error);
    } finally {
      if (exportBtn) exportBtn.disabled = false;
      if (importBtn) importBtn.disabled = false;
    }
  }

  async function exportFullBackup(): Promise<void> {
    const password = $('fullBackupPassword')?.value ?? '';
    const status = $('fullBackupStatus');
    if (Array.from(password).length < 8 || password.length > 1024) {
      if (status) status.textContent = t('Password must be at least 8 characters and at most 1024 UTF-16 units.');
      return;
    }
    if (password !== ($('fullBackupConfirm')?.value ?? '')) {
      if (status) status.textContent = t('The backup passwords do not match.');
      return;
    }
    const categories = Array.from(getDoc().querySelectorAll<HTMLInputElement>('[data-backup-category]:checked')).map(box => box.dataset.backupCategory || '');
    const names = categories.includes('sessions') ? Array.from(getDoc().querySelectorAll<HTMLInputElement>('#backupSessionList input:checked')).map(box => box.dataset.name || '') : [];
    const keys = categories.includes('ssh_keys') ? Array.from(getDoc().querySelectorAll<HTMLInputElement>('#backupKeyList input:checked')).map(box => box.dataset.name || '') : [];
    if (!selectionReady) {
      if (status) status.textContent = t('Wait for sessions and keys to load before exporting.');
      return;
    }
    if (!categories.length) {
      if (status) status.textContent = t('Select something to include in the backup.');
      return;
    }
    const exportBtn = $('fullBackupExport');
    if (exportBtn) exportBtn.disabled = true;
    if (status) status.textContent = t('Exporting…');
    try {
      const data = await apiPost<BackupApiResponse>('/api/backup/portable-export', {
        password,
        save_dir: (state.local && state.local.path) || '',
        categories, sessions: names, ssh_keys: keys,
      });
      if (!data || !data.success) {
        if (status) status.textContent = (data && data.error ? String(data.error) : '') || t('Export failed');
        return;
      }
      if (data.saved_path) {
        if (state.local && state.local.path) await loadLocal(state.local.path);
      } else if (data.data_base64) {
        const raw = atob(data.data_base64);
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
        bytes.fill(0);
        const d = getDoc();
        const link = d.createElement('a');
        link.href = url;
        link.download = data.filename || 'sshboss-backup.bin';
        d.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
      if (status) status.textContent = t('Encrypted backup download started.');
    } catch (e) {
      if (status) status.textContent = e instanceof Error ? e.message : String(e);
    } finally {
      const pw = $('fullBackupPassword');
      const cf = $('fullBackupConfirm');
      if (pw) pw.value = '';
      if (cf) cf.value = '';
      if (exportBtn) exportBtn.disabled = false;
    }
  }

  return {
    readFileAsArrayBuffer,
    bytesToBase64,
    clearVaultPasswordChange,
    openVaultPasswordChange,
    openVaultStageRecovery,
    inspectVaultStages,
    closeVaultPasswordChange,
    changeVaultPassword,
    closeFullBackup,
    openFullBackup,
    importFullBackup,
    reviewFullBackup,
    fullBackupFileChanged,
    exportFullBackup,
    loadBackupSelection,
    setBackupKeySelection,
    setBackupSessionSelection,
  };
}

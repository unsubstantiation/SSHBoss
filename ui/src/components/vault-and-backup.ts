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
  state: { local?: { path?: string }; remote?: { path?: string } };
  openModal(id: string): void;
  closeModal(id: string): void;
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
  doc?: Document;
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
    if (next.length < 6 || next.length > 1024) {
      if (status) status.textContent = t('Vault password must be 6 to 1024 characters.');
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

  function closeFullBackup(): void {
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
    openModal('fullBackupModal');
  }

  async function importFullBackup(): Promise<void> {
    const status = $('fullBackupStatus');
    const fileEl = $('fullBackupFile');
    const file = fileEl?.files && fileEl.files[0];
    if (!file) {
      if (status) status.textContent = t('Choose a full backup file first.');
      return;
    }
    if (file.size > 16 * 1024 * 1024 + 64) {
      if (status) status.textContent = t('Full backups are limited to 16 MiB in the GUI.');
      return;
    }
    const password = $('fullBackupPassword')?.value ?? '';
    const length = new TextEncoder().encode(password).length;
    if (length < 6 || length > 3072) {
      if (status) status.textContent = t('Backup password must be 6 to 3072 bytes.');
      return;
    }
    if (!$('fullBackupConfirmReplace')?.checked) {
      if (status) status.textContent = t('Confirm replacing current configuration before restoring a full backup.');
      return;
    }
    const exportBtn = $('fullBackupExport');
    const importBtn = $('fullBackupImport');
    if (exportBtn) exportBtn.disabled = true;
    if (importBtn) importBtn.disabled = true;
    if (status) status.textContent = t('Restoring…');
    try {
      const bytes = new Uint8Array(await readFileAsArrayBuffer(file));
      const data = await apiPost<BackupApiResponse>('/api/backup/import', {
        password,
        data_base64: bytesToBase64(bytes),
        confirm_replace: true,
      });
      bytes.fill(0);
      if (!data || !data.success) {
        if (status) status.textContent = data && data.error ? t(String(data.error)) : t('Restore failed.');
        await requireLocalVaultUnlock();
        return;
      }
      if (fileEl) fileEl.value = '';
      const rp = $('fullBackupConfirmReplace');
      if (rp) rp.checked = false;
      await loadTransferSettings();
      await loadSessions();
      await loadWorkspaces();
      await loadCustomCommands();
      await refreshStatus();
      await loadRemote((state.remote && state.remote.path) || '/');
      await refreshQueue();
      if (status) status.textContent = t('Full backup restored.');
    } catch (e) {
      if (status) status.textContent = e instanceof Error ? e.message : String(e);
    } finally {
      const pw = $('fullBackupPassword');
      const cf = $('fullBackupConfirm');
      if (pw) pw.value = '';
      if (cf) cf.value = '';
      if (exportBtn) exportBtn.disabled = false;
      if (importBtn) importBtn.disabled = false;
    }
  }

  async function exportFullBackup(): Promise<void> {
    const password = $('fullBackupPassword')?.value ?? '';
    const status = $('fullBackupStatus');
    const length = new TextEncoder().encode(password).length;
    if (length < 6 || length > 3072) {
      if (status) status.textContent = t('Backup password must be 6 to 3072 bytes.');
      return;
    }
    if (password !== ($('fullBackupConfirm')?.value ?? '')) {
      if (status) status.textContent = t('The backup passwords do not match.');
      return;
    }
    const exportBtn = $('fullBackupExport');
    if (exportBtn) exportBtn.disabled = true;
    if (status) status.textContent = t('Exporting…');
    try {
      const data = await apiPost<BackupApiResponse>('/api/backup/export', {
        password,
        save_dir: (state.local && state.local.path) || '',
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
    closeVaultPasswordChange,
    changeVaultPassword,
    closeFullBackup,
    openFullBackup,
    importFullBackup,
    exportFullBackup,
  };
}

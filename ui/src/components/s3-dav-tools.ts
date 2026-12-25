/**
 * S3 object version management and WebDAV locks, dead properties & ETag
 * precondition dialog controller.
 *
 * Extracted from inline `<script>` in `source/gui/web/index.html` into the
 * typed TypeScript bundle (`SSHBossCore`).
 */

import {
  hostConfirm,
  hostDocument,
  type ConfirmDialog,
} from '../platform/host-deps.js';
import { makeToastError } from '../platform/host-deps.js';
import { joinPath } from '../platform/paths.js';
import { sendAcceptingRisks } from '../platform/transfer-risks.js';
import { formatUtcTimestamp } from '../platform/format.js';

export interface S3DavElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  appendChild(child: Node): Node;
}

export interface S3DavTabLike {
  id: number;
  remote_dir?: string;
}

export interface S3DavStateLike {
  local: {
    path: string;
  };
  remote: {
    path: string;
  };
}

export interface S3DavPreferencesLike {
  confirm_overwrite?: boolean;
}

export interface S3DavToolsDeps {
  $(id: string): S3DavElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: S3DavStateLike;
  getPreferences(): S3DavPreferencesLike | null | undefined;
  activeTab(): S3DavTabLike | null | undefined;
  selectedNames(side: 'local' | 'remote'): string[];
  openModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  formatBytes(bytes: number): string;
  apiPost<T = Record<string, unknown>>(
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T>;
  refreshQueue(): unknown;
  loadRemote(path: string): Promise<unknown>;
  doc?: Document;
  confirmDialog?: ConfirmDialog;
}

interface S3VersionEntry {
  version_id: string;
  is_latest?: boolean;
  is_delete_marker?: boolean;
  size?: number;
  mtime?: number;
}

interface S3VersionsResponse {
  success?: boolean;
  error?: unknown;
  versions?: S3VersionEntry[];
}

interface S3VersionDownloadResponse {
  success?: boolean;
  error?: unknown;
  conflicts?: string[];
}

interface SimpleActionResponse {
  success?: boolean;
  error?: unknown;
  token?: string;
  value?: string | null;
  etag?: string | null;
  missing?: boolean;
}

export interface S3DavToolsController {
  suggestS3VersionLeafName(objectName: string, versionId: string): string;
  openS3Versions(): Promise<void>;
  refreshS3Versions(): Promise<void>;
  downloadS3VersionCopy(name: string, versionId: string): Promise<void>;
  downloadS3Version(
    name: string,
    versionId: string,
    explicitTargetName?: string,
  ): Promise<void>;
  deleteS3Version(name: string, versionId: string): Promise<void>;
  restoreS3Version(name: string, versionId: string): Promise<void>;
  davLockCacheKey(tab: S3DavTabLike | null | undefined, name: string): string;
  openDavTools(): void;
  lockDavResource(): Promise<void>;
  loadDavLockToken(): Promise<void>;
  unlockDavResource(): Promise<void>;
  getDavProperty(): Promise<void>;
  saveDavProperty(): Promise<void>;
  removeDavProperty(): Promise<void>;
  getDavEtag(): Promise<void>;
  setDavEtagPrecondition(mode: string): Promise<void>;
  clearDavEtagPrecondition(): Promise<void>;
}

export function suggestS3VersionLeafName(objectName: string, versionId: string): string {
  const leaf = String(objectName || '').replace(/^.*[\\/]/, '') || 'object';
  const safeVer =
    String(versionId || 'ver')
      .replace(/[^A-Za-z0-9._-]+/g, '_')
      .slice(0, 16) || 'ver';
  const dot = leaf.lastIndexOf('.');
  if (dot > 0 && dot < leaf.length - 1) {
    return `${leaf.slice(0, dot)}.v-${safeVer}${leaf.slice(dot)}`;
  }
  return `${leaf}.v-${safeVer}`;
}

export function createS3DavToolsController(deps: S3DavToolsDeps): S3DavToolsController {
  const {
    $,
    t,
    state,
    getPreferences,
    activeTab,
    selectedNames,
    openModal,
    toast,
    errorMessage,
    formatBytes,
    apiPost,
    refreshQueue,
    loadRemote,
  } = deps;
  const toastError = makeToastError(toast, errorMessage);
  const doc = (): Document => hostDocument(deps.doc);
  const confirmUser = hostConfirm(deps.confirmDialog);

  const davSessionLocks: Record<string, string> = Object.create(null) as Record<string, string>;

  async function openS3Versions(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const names = selectedNames('remote');
    const nameInput = $('s3VersionsName');
    if (names.length === 1 && names[0] !== undefined && nameInput) {
      nameInput.value = names[0];
    }
    const targetInput = $('s3VersionsTargetName');
    if (targetInput) {
      targetInput.value = '';
    }
    const resumeBox = $('s3VersionResume');
    if (resumeBox) {
      resumeBox.checked = false;
    }
    const status = $('s3VersionsStatus');
    if (status) {
      status.textContent = '';
    }
    const list = $('s3VersionsList');
    if (list) {
      list.innerHTML = '';
    }
    openModal('s3VersionsModal');
    if (nameInput && nameInput.value.trim()) {
      await refreshS3Versions();
    }
  }

  async function refreshS3Versions(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('s3VersionsName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const status = $('s3VersionsStatus');
    if (!name) {
      if (status) {
        status.textContent = t('Enter an object name.');
      }
      return;
    }
    const res = await apiPost<S3VersionsResponse>('/api/s3/versions', { tab: tab.id, name });
    const list = $('s3VersionsList');
    if (list) {
      list.innerHTML = '';
    }
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot list S3 object versions.'));
      }
      return;
    }
    const versions = Array.isArray(res.versions) ? res.versions : [];
    if (status) {
      status.textContent = t('{count} version(s) found.', { count: versions.length });
    }
    if (!list) {
      return;
    }
    const d = doc();
    for (const ver of versions) {
      const tr = d.createElement('tr');
      const tdId = d.createElement('td');
      tdId.textContent =
        ver.version_id +
        (ver.is_latest ? ' (latest)' : '') +
        (ver.is_delete_marker ? ' [delete-marker]' : '');
      const tdSize = d.createElement('td');
      tdSize.textContent = ver.is_delete_marker ? '' : formatBytes(ver.size || 0);
      const tdDate = d.createElement('td');
      tdDate.textContent = ver.mtime ? formatUtcTimestamp(ver.mtime) : '';
      const tdAct = d.createElement('td');
      if (!ver.is_delete_marker) {
        const dlBtn = d.createElement('button');
        dlBtn.className = 'btn';
        dlBtn.textContent = t('Download');
        dlBtn.addEventListener('click', () => {
          void downloadS3Version(name, ver.version_id);
        });
        tdAct.appendChild(dlBtn);
        const copyBtn = d.createElement('button');
        copyBtn.className = 'btn';
        copyBtn.style.marginLeft = '6px';
        copyBtn.textContent = t('Save copy');
        copyBtn.addEventListener('click', () => {
          void downloadS3VersionCopy(name, ver.version_id);
        });
        tdAct.appendChild(copyBtn);
        if (!ver.is_latest) {
          const restoreBtn = d.createElement('button');
          restoreBtn.className = 'btn s3-version-restore';
          restoreBtn.style.marginLeft = '6px';
          restoreBtn.textContent = t('Restore');
          restoreBtn.addEventListener('click', () => {
            void restoreS3Version(name, ver.version_id);
          });
          tdAct.appendChild(restoreBtn);
        }
      }
      const delBtn = d.createElement('button');
      delBtn.className = 'btn';
      delBtn.style.marginLeft = '6px';
      delBtn.textContent = t('Delete');
      delBtn.addEventListener('click', () => {
        void deleteS3Version(name, ver.version_id);
      });
      tdAct.appendChild(delBtn);
      tr.appendChild(tdId);
      tr.appendChild(tdSize);
      tr.appendChild(tdDate);
      tr.appendChild(tdAct);
      list.appendChild(tr);
    }
  }

  async function downloadS3VersionCopy(name: string, versionId: string): Promise<void> {
    const suggested = suggestS3VersionLeafName(name, versionId);
    const targetInput = $('s3VersionsTargetName');
    if (targetInput) {
      targetInput.value = suggested;
    }
    await downloadS3Version(name, versionId, suggested);
  }

  async function downloadS3Version(
    name: string,
    versionId: string,
    explicitTargetName?: string,
  ): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const targetInput = $('s3VersionsTargetName');
    const targetName = (
      explicitTargetName !== undefined
        ? String(explicitTargetName || '')
        : (targetInput && targetInput.value) || ''
    ).trim();
    const resumeBox = $('s3VersionResume');
    const payload: Record<string, unknown> = {
      tab: tab.id,
      name,
      version_id: versionId,
      local_dir: state.local.path,
      resume: Boolean(resumeBox && resumeBox.checked),
    };
    if (targetName) {
      payload.target_name = targetName;
    }
    const riskRun = await sendAcceptingRisks(
      (approvals) =>
        apiPost<S3VersionDownloadResponse>('/api/s3/version-download', { ...payload, ...approvals }),
      { risks: ['saf_publication_risk'], confirm: confirmUser, t },
    );
    if (riskRun.cancelled) return;
    let res = riskRun.reply;
    if (res && !res.success && Array.isArray(res.conflicts) && res.conflicts.length) {
      const preferences = getPreferences();
      const mustConfirm = !preferences || preferences.confirm_overwrite !== false;
      if (mustConfirm) {
        const conflictName = String(res.conflicts[0] || targetName || name);
        const approved = confirmUser(
          t('Local file "{name}" already exists. Overwrite it?', { name: conflictName }),
        );
        if (!approved) {
          return;
        }
      }
      res = await apiPost<S3VersionDownloadResponse>('/api/s3/version-download', {
        ...payload,
        overwrite: 'overwrite',
      });
    }
    if (!res || !res.success) {
      toastError(res && res.error, t('Cannot queue S3 version download.'));
      return;
    }
    toast(t('Queued download of version {version}.', { version: versionId }));
    refreshQueue();
  }

  async function runS3VersionAction(
    endpoint: string,
    name: string,
    versionId: string,
    failureMessage: string,
    successMessage: string,
  ): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const res = await apiPost<SimpleActionResponse>(endpoint, {
      tab: tab.id,
      name,
      version_id: versionId,
    });
    if (!res || !res.success) {
      toastError(res && res.error, failureMessage);
      return;
    }
    toast(successMessage);
    await refreshS3Versions();
    await loadRemote(state.remote.path);
  }

  async function deleteS3Version(name: string, versionId: string): Promise<void> {
    await runS3VersionAction(
      '/api/s3/version-delete',
      name,
      versionId,
      t('Cannot delete S3 object version.'),
      t('Deleted version {version}.', { version: versionId }),
    );
  }

  async function restoreS3Version(name: string, versionId: string): Promise<void> {
    await runS3VersionAction(
      '/api/s3/version-restore',
      name,
      versionId,
      t('Cannot restore S3 object version.'),
      t('Restored version {version}.', { version: versionId }),
    );
  }

  function davLockCacheKey(tab: S3DavTabLike | null | undefined, name: string): string {
    if (!tab || !name) {
      return '';
    }
    return `${String(tab.id)}:${joinPath(tab.remote_dir || '/', name)}`;
  }

  function openDavTools(): void {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const names = selectedNames('remote');
    const nameInput = $('davResourceName');
    if (names.length === 1 && names[0] !== undefined && nameInput) {
      nameInput.value = names[0];
    }
    const currentName = ((nameInput && nameInput.value) || '').trim();
    const cachedLock = davLockCacheKey(tab, currentName);
    const lockInput = $('davLockToken');
    const cachedValue = cachedLock ? davSessionLocks[cachedLock] : undefined;
    if (lockInput && cachedValue) {
      lockInput.value = cachedValue;
    }
    setDavInput('davEtagValue', '');
    setDavStatus('');
    openModal('davToolsModal');
  }

  /* Every DAV action goes to the connected tab for the named resource. A
   * failure lands in the status line with the action's own fallback wording,
   * and the action then has no answer to show. */
  async function davRequest(
    path: string,
    fields: Record<string, unknown>,
    fallback: string,
  ): Promise<{ res: SimpleActionResponse; lockKey: string } | null> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return null;
    }
    const name = davInput('davResourceName');
    const res = await apiPost<SimpleActionResponse>(path, { tab: tab.id, name, ...fields });
    if (!res || !res.success) {
      setDavStatus(errorMessage(res && res.error, fallback));
      return null;
    }
    return { res, lockKey: davLockCacheKey(tab, name) };
  }

  function davInput(id: string): string {
    return ($(id)?.value || '').trim();
  }

  function setDavInput(id: string, value: unknown): void {
    const input = $(id);
    if (input) {
      input.value = value == null ? '' : String(value);
    }
  }

  function setDavStatus(text: string): void {
    const status = $('davToolsStatus');
    if (status) {
      status.textContent = text;
    }
  }

  async function lockDavResource(): Promise<void> {
    const timeoutSecs = parseInt($('davLockTimeout')?.value || '', 10) || 300;
    const done = await davRequest(
      '/api/dav/lock',
      { timeout_secs: timeoutSecs },
      t('Cannot lock WebDAV item.'),
    );
    if (!done) {
      return;
    }
    const token = done.res.token || '';
    setDavInput('davLockToken', token);
    if (done.lockKey && token) {
      davSessionLocks[done.lockKey] = token;
    }
    setDavStatus(t('Locked item with token {token}.', { token }));
  }

  async function loadDavLockToken(): Promise<void> {
    const done = await davRequest(
      '/api/dav/lock',
      { action: 'get' },
      t('Cannot query WebDAV lock token.'),
    );
    if (!done) {
      return;
    }
    const token = done.res.token ? String(done.res.token) : '';
    setDavInput('davLockToken', token);
    if (done.lockKey) {
      if (token) {
        davSessionLocks[done.lockKey] = token;
      } else {
        delete davSessionLocks[done.lockKey];
      }
    }
    setDavStatus(
      token
        ? t('Loaded active lock token {token}.', { token })
        : t('No active lock held for this item.'),
    );
  }

  async function unlockDavResource(): Promise<void> {
    const done = await davRequest(
      '/api/dav/unlock',
      { token: davInput('davLockToken') },
      t('Cannot unlock WebDAV item.'),
    );
    if (!done) {
      return;
    }
    setDavInput('davLockToken', '');
    if (done.lockKey) {
      delete davSessionLocks[done.lockKey];
    }
    setDavStatus(t('Unlocked WebDAV item.'));
  }

  async function getDavProperty(): Promise<void> {
    const done = await davRequest(
      '/api/dav/property',
      { action: 'get', property: davInput('davPropName') },
      t('Cannot read WebDAV property.'),
    );
    if (!done) {
      return;
    }
    setDavInput('davPropValue', done.res.value);
    setDavStatus(
      done.res.value == null ? t('Property is not set.') : t('Loaded WebDAV property.'),
    );
  }

  async function saveDavProperty(): Promise<void> {
    const value = $('davPropValue')?.value || '';
    const done = await davRequest(
      '/api/dav/property',
      { action: 'set', property: davInput('davPropName'), value },
      t('Cannot write WebDAV property.'),
    );
    if (done) {
      setDavStatus(t('Saved WebDAV property.'));
    }
  }

  async function removeDavProperty(): Promise<void> {
    const done = await davRequest(
      '/api/dav/property',
      { action: 'remove', property: davInput('davPropName') },
      t('Cannot remove WebDAV property.'),
    );
    if (done) {
      setDavInput('davPropValue', '');
      setDavStatus(t('Removed WebDAV property.'));
    }
  }

  async function getDavEtag(): Promise<void> {
    const done = await davRequest('/api/dav/etag', { action: 'get' }, t('Cannot read WebDAV ETag.'));
    if (!done) {
      return;
    }
    const { etag, missing } = done.res;
    setDavInput('davEtagValue', etag);
    if (missing) {
      setDavStatus(t('Resource does not exist.'));
    } else if (!etag) {
      setDavStatus(t('Server reported no ETag.'));
    } else {
      setDavStatus(t('Loaded WebDAV ETag {etag}.', { etag: String(etag) }));
    }
  }

  async function setDavEtagPrecondition(mode: string): Promise<void> {
    const etag = davInput('davEtagValue');
    const action = mode === 'nomatch' ? 'nomatch' : 'match';
    const done = await davRequest(
      '/api/dav/etag',
      { action, etag },
      t('Cannot set WebDAV ETag precondition.'),
    );
    if (!done) {
      return;
    }
    const savedEtag = done.res.etag ? String(done.res.etag) : etag;
    setDavInput('davEtagValue', savedEtag);
    setDavStatus(
      action === 'nomatch'
        ? t('Saved If-None-Match precondition {etag}.', { etag: savedEtag })
        : t('Saved If-Match precondition {etag}.', { etag: savedEtag }),
    );
  }

  async function clearDavEtagPrecondition(): Promise<void> {
    const done = await davRequest(
      '/api/dav/etag',
      { action: 'clear' },
      t('Cannot clear WebDAV ETag precondition.'),
    );
    if (done) {
      setDavStatus(t('Cleared WebDAV ETag precondition.'));
    }
  }

  return {
    suggestS3VersionLeafName,
    openS3Versions,
    refreshS3Versions,
    downloadS3VersionCopy,
    downloadS3Version,
    deleteS3Version,
    restoreS3Version,
    davLockCacheKey,
    openDavTools,
    lockDavResource,
    loadDavLockToken,
    unlockDavResource,
    getDavProperty,
    saveDavProperty,
    removeDavProperty,
    getDavEtag,
    setDavEtagPrecondition,
    clearDavEtagPrecondition,
  };
}

/**
 * S3 object version management and WebDAV locks, dead properties & ETag
 * precondition dialog controller.
 *
 * Extracted from inline `<script>` in `source/gui/web/index.html` into the
 * typed TypeScript bundle (`SSHBossCore`).
 */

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
  joinPath(base: string, leaf: string, isRemote?: boolean): string;
  apiPost<T = Record<string, unknown>>(
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T>;
  refreshQueue(): unknown;
  loadRemote(path: string): Promise<unknown>;
  doc?: Document;
  confirmDialog?: (message: string) => boolean;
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
  saf_publication_risk?: boolean;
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
    joinPath,
    apiPost,
    refreshQueue,
    loadRemote,
  } = deps;
  const doc = (): Document => deps.doc ?? document;
  const confirmUser = (message: string): boolean => {
    if (deps.confirmDialog) {
      return deps.confirmDialog(message);
    }
    return typeof window !== 'undefined' && typeof window.confirm === 'function'
      ? window.confirm(message)
      : false;
  };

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
      tdDate.textContent = ver.mtime
        ? new Date(ver.mtime * 1000).toISOString().slice(0, 19).replace('T', ' ')
        : '';
      const tdAct = d.createElement('td');
      if (!ver.is_delete_marker) {
        const dlBtn = d.createElement('button');
        dlBtn.className = 'btn';
        dlBtn.textContent = t('Download');
        dlBtn.onclick = () => {
          void downloadS3Version(name, ver.version_id);
        };
        tdAct.appendChild(dlBtn);
        const copyBtn = d.createElement('button');
        copyBtn.className = 'btn';
        copyBtn.style.marginLeft = '6px';
        copyBtn.textContent = t('Save copy');
        copyBtn.onclick = () => {
          void downloadS3VersionCopy(name, ver.version_id);
        };
        tdAct.appendChild(copyBtn);
        if (!ver.is_latest) {
          const restoreBtn = d.createElement('button');
          restoreBtn.className = 'btn s3-version-restore';
          restoreBtn.style.marginLeft = '6px';
          restoreBtn.textContent = t('Restore');
          restoreBtn.onclick = () => {
            void restoreS3Version(name, ver.version_id);
          };
          tdAct.appendChild(restoreBtn);
        }
      }
      const delBtn = d.createElement('button');
      delBtn.className = 'btn';
      delBtn.style.marginLeft = '6px';
      delBtn.textContent = t('Delete');
      delBtn.onclick = () => {
        void deleteS3Version(name, ver.version_id);
      };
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
    let res = await apiPost<S3VersionDownloadResponse>('/api/s3/version-download', payload);
    if (res && res.saf_publication_risk) {
      if (
        !confirmUser(
          t(
            'Android granted folders cannot guarantee no-overwrite during concurrent changes. Another file may be overwritten, and interruption may leave a partial document. Continue?',
          ),
        )
      ) {
        return;
      }
      payload.accept_saf_publication_risk = true;
      res = await apiPost<S3VersionDownloadResponse>('/api/s3/version-download', payload);
    }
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
      toast(errorMessage(res && res.error, t('Cannot queue S3 version download.')), true);
      return;
    }
    toast(t('Queued download of version {version}.', { version: versionId }));
    refreshQueue();
  }

  async function deleteS3Version(name: string, versionId: string): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const res = await apiPost<SimpleActionResponse>('/api/s3/version-delete', {
      tab: tab.id,
      name,
      version_id: versionId,
    });
    if (!res || !res.success) {
      toast(errorMessage(res && res.error, t('Cannot delete S3 object version.')), true);
      return;
    }
    toast(t('Deleted version {version}.', { version: versionId }));
    await refreshS3Versions();
    await loadRemote(state.remote.path);
  }

  async function restoreS3Version(name: string, versionId: string): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const res = await apiPost<SimpleActionResponse>('/api/s3/version-restore', {
      tab: tab.id,
      name,
      version_id: versionId,
    });
    if (!res || !res.success) {
      toast(errorMessage(res && res.error, t('Cannot restore S3 object version.')), true);
      return;
    }
    toast(t('Restored version {version}.', { version: versionId }));
    await refreshS3Versions();
    await loadRemote(state.remote.path);
  }

  function davLockCacheKey(tab: S3DavTabLike | null | undefined, name: string): string {
    if (!tab || !name) {
      return '';
    }
    return `${String(tab.id)}:${joinPath(tab.remote_dir || '/', name, true)}`;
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
    const etagInput = $('davEtagValue');
    if (etagInput) {
      etagInput.value = '';
    }
    const status = $('davToolsStatus');
    if (status) {
      status.textContent = '';
    }
    openModal('davToolsModal');
  }

  async function lockDavResource(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const timeoutInput = $('davLockTimeout');
    const timeoutSecs = parseInt(timeoutInput?.value || '', 10) || 300;
    const res = await apiPost<SimpleActionResponse>('/api/dav/lock', {
      tab: tab.id,
      name,
      timeout_secs: timeoutSecs,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot lock WebDAV item.'));
      }
      return;
    }
    const lockInput = $('davLockToken');
    if (lockInput) {
      lockInput.value = res.token || '';
    }
    const key = davLockCacheKey(tab, name);
    if (key && res.token) {
      davSessionLocks[key] = res.token;
    }
    if (status) {
      status.textContent = t('Locked item with token {token}.', { token: res.token || '' });
    }
  }

  async function loadDavLockToken(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/lock', {
      tab: tab.id,
      name,
      action: 'get',
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot query WebDAV lock token.'));
      }
      return;
    }
    const token = res.token ? String(res.token) : '';
    const lockInput = $('davLockToken');
    if (lockInput) {
      lockInput.value = token;
    }
    const key = davLockCacheKey(tab, name);
    if (key) {
      if (token) {
        davSessionLocks[key] = token;
      } else {
        delete davSessionLocks[key];
      }
    }
    if (status) {
      status.textContent = token
        ? t('Loaded active lock token {token}.', { token })
        : t('No active lock held for this item.');
    }
  }

  async function unlockDavResource(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const lockInput = $('davLockToken');
    const token = lockInput?.value ? lockInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/unlock', {
      tab: tab.id,
      name,
      token,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot unlock WebDAV item.'));
      }
      return;
    }
    if (lockInput) {
      lockInput.value = '';
    }
    const key = davLockCacheKey(tab, name);
    if (key) {
      delete davSessionLocks[key];
    }
    if (status) {
      status.textContent = t('Unlocked WebDAV item.');
    }
  }

  async function getDavProperty(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const propInput = $('davPropName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const property = propInput?.value ? propInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/property', {
      tab: tab.id,
      name,
      action: 'get',
      property,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot read WebDAV property.'));
      }
      return;
    }
    const valInput = $('davPropValue');
    if (valInput) {
      valInput.value = res.value == null ? '' : String(res.value);
    }
    if (status) {
      status.textContent =
        res.value == null ? t('Property is not set.') : t('Loaded WebDAV property.');
    }
  }

  async function saveDavProperty(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const propInput = $('davPropName');
    const valInput = $('davPropValue');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const property = propInput?.value ? propInput.value.trim() : '';
    const value = valInput?.value || '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/property', {
      tab: tab.id,
      name,
      action: 'set',
      property,
      value,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot write WebDAV property.'));
      }
      return;
    }
    if (status) {
      status.textContent = t('Saved WebDAV property.');
    }
  }

  async function removeDavProperty(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const propInput = $('davPropName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const property = propInput?.value ? propInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/property', {
      tab: tab.id,
      name,
      action: 'remove',
      property,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot remove WebDAV property.'));
      }
      return;
    }
    const valInput = $('davPropValue');
    if (valInput) {
      valInput.value = '';
    }
    if (status) {
      status.textContent = t('Removed WebDAV property.');
    }
  }

  async function getDavEtag(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/etag', {
      tab: tab.id,
      name,
      action: 'get',
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(res && res.error, t('Cannot read WebDAV ETag.'));
      }
      return;
    }
    const etagInput = $('davEtagValue');
    if (etagInput) {
      etagInput.value = res.etag == null ? '' : String(res.etag);
    }
    if (status) {
      if (res.missing) {
        status.textContent = t('Resource does not exist.');
      } else if (!res.etag) {
        status.textContent = t('Server reported no ETag.');
      } else {
        status.textContent = t('Loaded WebDAV ETag {etag}.', { etag: String(res.etag) });
      }
    }
  }

  async function setDavEtagPrecondition(mode: string): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const etagInput = $('davEtagValue');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const etag = etagInput?.value ? etagInput.value.trim() : '';
    const action = mode === 'nomatch' ? 'nomatch' : 'match';
    const res = await apiPost<SimpleActionResponse>('/api/dav/etag', {
      tab: tab.id,
      name,
      action,
      etag,
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(
          res && res.error,
          t('Cannot set WebDAV ETag precondition.'),
        );
      }
      return;
    }
    const savedEtag = res.etag ? String(res.etag) : etag;
    if (etagInput) {
      etagInput.value = savedEtag;
    }
    if (status) {
      status.textContent =
        action === 'nomatch'
          ? t('Saved If-None-Match precondition {etag}.', { etag: savedEtag })
          : t('Saved If-Match precondition {etag}.', { etag: savedEtag });
    }
  }

  async function clearDavEtagPrecondition(): Promise<void> {
    const tab = activeTab();
    if (!tab) {
      toast(t('Not connected.'), true);
      return;
    }
    const nameInput = $('davResourceName');
    const name = nameInput?.value ? nameInput.value.trim() : '';
    const res = await apiPost<SimpleActionResponse>('/api/dav/etag', {
      tab: tab.id,
      name,
      action: 'clear',
    });
    const status = $('davToolsStatus');
    if (!res || !res.success) {
      if (status) {
        status.textContent = errorMessage(
          res && res.error,
          t('Cannot clear WebDAV ETag precondition.'),
        );
      }
      return;
    }
    if (status) {
      status.textContent = t('Cleared WebDAV ETag precondition.');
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

/**
 * Directory synchronization dialog, preview exclusion tree, and conflict policy controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import { escapeHtml } from '../platform/html.js';

export interface SyncOptionElementLike {
  value: string;
  disabled: boolean;
}

export interface SyncElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  textContent: string | null;
  innerHTML: string;
  style: { display: string };
  options: ArrayLike<SyncOptionElementLike>;
  selectedOptions: ArrayLike<SyncOptionElementLike>;
  selectedIndex: number;
  appendChild(child: Node): Node;
}

export interface SyncPlanItem {
  path: string;
  action: string;
  reason?: string;
  is_dir?: boolean;
}

export interface SyncPlan {
  items: SyncPlanItem[];
  summary?: Record<string, number>;
}

export interface SyncStateLike {
  local: { path: string };
  remote: { path: string };
  syncPlan: SyncPlan | null;
  syncExcludedPaths: Set<string>;
  syncPreviewSignature: string;
}

export interface SynchronizationDeps {
  $(id: string): SyncElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  translateReason(reason: unknown): string;
  state: SyncStateLike;
  tabId(): number;
  openModal(id: string): void;
  closeModal(id: string): void;
  switchTab(tab: string): void;
  refreshQueue(): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  confirmDialog?: (message: string) => boolean;
}

interface SyncPreviewResponse {
  success?: boolean;
  error?: unknown;
  plan?: SyncPlan;
}

interface SyncRunResponse {
  success?: boolean;
  error?: unknown;
  saf_publication_risk?: boolean;
  staged_publish_risk?: boolean;
}

export function createSynchronizationController(deps: SynchronizationDeps) {
  const {
    $, t, translateReason, state, tabId,
    openModal, closeModal, switchTab, refreshQueue,
    toast, errorMessage, apiPost,
  } = deps;
  const getDoc = (): Document => deps.doc ?? document;
  const askConfirm = (msg: string): boolean =>
    deps.confirmDialog ? deps.confirmDialog(msg) : confirm(msg);

  function openSynchronize(): void {
    // A granted side plans through LocalFs and stages file bytes, so the
    // dialogue is offered for granted folders too.
    const localEl = $('syncLocal');
    const remoteEl = $('syncRemote');
    const previewBox = $('syncPreviewBox');
    const mirrorEl = $('syncMirror');
    if (localEl) localEl.value = state.local.path;
    if (remoteEl) remoteEl.value = state.remote.path;
    if (previewBox) previewBox.style.display = 'none';
    state.syncPlan = null;
    state.syncExcludedPaths = new Set();
    state.syncPreviewSignature = '';
    // A mirror from the previous visit would silently keep deleting.
    if (mirrorEl) mirrorEl.checked = false;
    syncModeChanged();
    openModal('syncModal');
  }

  /* The 'both' direction decides from the record of the previous
   * synchronization rather than from the files, so the console refuses a
   * comparison it could not honour there. Offering only the ones it can is
   * better than letting a preview fail on a setting the dialog suggested. */
  function syncModeChanged(): void {
    const modeEl = $('syncMode');
    const criteria = $('syncCriteria');
    const hintEl = $('syncHint');
    if (!modeEl || !criteria) return;
    const both = modeEl.value === 'both';
    for (let i = 0; i < criteria.options.length; i++) {
      const opt = criteria.options[i];
      if (!opt) continue;
      opt.disabled = both &&
        (opt.value === 'none' || opt.value.indexOf('checksum') >= 0);
    }
    const selectedOpt = criteria.options[criteria.selectedIndex];
    if (criteria.selectedOptions.length === 0 || (selectedOpt && selectedOpt.disabled)) {
      criteria.value = 'either';
    }
    if (hintEl) {
      hintEl.textContent = both
        ? t("Both directions compare the record of the previous synchronization, so the contents of the files are not read.")
        : t("A preview does not change anything; it only compares the two trees.");
    }
  }

  function syncMirrorChanged(): void {
    const mirrorEl = $('syncMirror');
    const mirror = !!(mirrorEl && mirrorEl.checked);
    if (!mirror) { syncModeChanged(); return; }
    // A mirror is a one-way copy; two-way would have nothing to compare.
    const modeEl = $('syncMode');
    if (modeEl && modeEl.value === 'both') modeEl.value = 'remote';
    syncModeChanged();
    const deleteEl = $('syncDelete');
    const hintEl = $('syncHint');
    if (deleteEl) deleteEl.checked = true;
    if (hintEl) {
      hintEl.textContent = t("A mirror copies one way and deletes everything at the target that the source does not have. Files are deleted without asking again.");
    }
  }

  function isActionableSyncItem(item: SyncPlanItem | null | undefined): boolean {
    return !!(item && ['upload', 'download', 'delete-local', 'delete-remote'].includes(item.action));
  }

  function syncPermissionsChanged(): void {
    const sel = $('syncPermissions');
    const oct = $('syncPermissionsOctal');
    if (!sel || !oct) return;
    oct.style.display = sel.value === 'mode' ? '' : 'none';
  }

  function syncSettings(): Record<string, unknown> {
    const conflictEl = $('syncConflict');
    const transferEl = $('syncTransferMode');
    const speedEl = $('syncSpeed');
    const preserveTimeEl = $('syncPreserveTime');
    const settings: Record<string, unknown> = {
      tab: tabId(),
      mode: $('syncMode')?.value ?? 'remote',
      local_dir: $('syncLocal')?.value ?? '',
      remote_dir: $('syncRemote')?.value ?? '',
      criteria: $('syncCriteria')?.value ?? 'either',
      conflict: conflictEl ? conflictEl.value : 'skip',
      filemask: ($('syncMask')?.value ?? '').trim(),
      transfer: transferEl ? transferEl.value : 'binary',
      speed: parseInt(speedEl?.value ?? '', 10) || 0,
      preserve_time: preserveTimeEl ? preserveTimeEl.checked : true,
      recursive: !!$('syncRecursive')?.checked,
      delete: !!$('syncDelete')?.checked,
      mirror: !!$('syncMirror')?.checked,
    };
    const permEl = $('syncPermissions');
    const permKind = permEl ? permEl.value : '';
    if (permKind === 'fromfile') {
      settings.permissions = 'fromfile';
    } else if (permKind === 'mode') {
      const octEl = $('syncPermissionsOctal');
      const oct = (octEl ? octEl.value : '').trim();
      if (oct) settings.permissions = oct;
    }
    return settings;
  }

  async function resolveSyncConflictPolicy(policy: string): Promise<void> {
    const conflictEl = $('syncConflict');
    if (conflictEl) conflictEl.value = policy;
    await previewSynchronization();
  }

  function syncUpdatePreviewExclusionDom(): void {
    const excluded = state.syncExcludedPaths || new Set<string>();
    const rows = getDoc().querySelectorAll<HTMLElement>('#syncPreview .plan-item[data-sync-path]');
    for (const row of rows) {
      const p = row.dataset.syncPath || '';
      const box = row.querySelector<HTMLInputElement>('.sync-item-check');
      const isExcluded = excluded.has(p);
      row.classList.toggle('excluded', isExcluded);
      if (box) box.checked = !isExcluded;
    }
  }

  function setAllSyncPreviewItems(included: boolean): void {
    if (!state.syncPlan || !Array.isArray(state.syncPlan.items)) return;
    if (!state.syncExcludedPaths) state.syncExcludedPaths = new Set();
    state.syncExcludedPaths.clear();
    if (!included) {
      for (const item of state.syncPlan.items) {
        if (isActionableSyncItem(item)) state.syncExcludedPaths.add(item.path);
      }
    }
    syncUpdatePreviewExclusionDom();
  }

  function toggleSyncPreviewItem(relPath: string, included: boolean): void {
    if (!state.syncPlan || !Array.isArray(state.syncPlan.items)) return;
    if (!state.syncExcludedPaths) state.syncExcludedPaths = new Set();
    const items = state.syncPlan.items;
    const target = items.find(it => it.path === relPath);
    if (!included) {
      state.syncExcludedPaths.add(relPath);
      if (target && target.is_dir) {
        const prefix = relPath + '/';
        for (const it of items) {
          if (isActionableSyncItem(it) && it.path.startsWith(prefix)) {
            state.syncExcludedPaths.add(it.path);
          }
        }
      }
      // Keeping a child means its ancestor directory cannot be deleted.
      let cur = relPath;
      while (cur.indexOf('/') > 0) {
        cur = cur.slice(0, cur.lastIndexOf('/'));
        const anc = items.find(it => it.path === cur && it.is_dir);
        if (anc && (anc.action === 'delete-local' || anc.action === 'delete-remote')) {
          state.syncExcludedPaths.add(anc.path);
        }
      }
    } else {
      state.syncExcludedPaths.delete(relPath);
      if (target && target.is_dir) {
        const prefix = relPath + '/';
        for (const it of items) {
          if (isActionableSyncItem(it) && it.path.startsWith(prefix)) {
            state.syncExcludedPaths.delete(it.path);
          }
        }
      }
      // Including a child for upload/download also includes its ancestor directory creation.
      let cur = relPath;
      while (cur.indexOf('/') > 0) {
        cur = cur.slice(0, cur.lastIndexOf('/'));
        const anc = items.find(it => it.path === cur && it.is_dir);
        if (anc && (anc.action === 'upload' || anc.action === 'download')) {
          state.syncExcludedPaths.delete(anc.path);
        }
      }
    }
    syncUpdatePreviewExclusionDom();
  }

  async function previewSynchronization(): Promise<void> {
    const d = getDoc();
    const settings = syncSettings();
    const result = await apiPost<SyncPreviewResponse>('/api/sync/preview', settings);
    if (!result.success || !result.plan) {
      toast(errorMessage(result.error, t("Cannot read the plan.")), true);
      return;
    }
    state.syncPlan = result.plan;
    state.syncExcludedPaths = new Set();
    state.syncPreviewSignature = JSON.stringify(settings);
    const summary = result.plan.summary || {};
    const summaryEl = $('syncSummary');
    if (summaryEl) {
      summaryEl.textContent = t(
        "{upload} to upload, {download} to download, {local} local and {remote} remote deletions, {conflicts} conflict(s), {unchanged} unchanged.",
        {
          upload: summary.upload || 0,
          download: summary.download || 0,
          local: summary['delete-local'] || 0,
          remote: summary['delete-remote'] || 0,
          conflicts: summary.conflict || 0,
          unchanged: summary.unchanged || 0,
        },
      );
      const actionableCount = (result.plan.items || []).filter(isActionableSyncItem).length;
      if (actionableCount > 0) {
        const selectBar = d.createElement('span');
        selectBar.className = 'plan-select-bar';
        selectBar.innerHTML =
          ("<button type=\"button\" class=\"btn tiny\" onclick=\"setAllSyncPreviewItems(true)\">" + escapeHtml(t("Select all")) + "</button>") +
          ("<button type=\"button\" class=\"btn tiny\" onclick=\"setAllSyncPreviewItems(false)\">" + escapeHtml(t("Clear all")) + "</button>");
        summaryEl.appendChild(selectBar);
      }
      if ((summary.conflict || 0) > 0) {
        const bar = d.createElement('span');
        bar.className = 'plan-conflict-bar';
        bar.innerHTML = ("<span>" + escapeHtml(t("Resolve:")) + "</span>") +
          ("<button class=\"btn tiny\" onclick=\"resolveSyncConflictPolicy('local')\">" + escapeHtml(t("Local wins")) + "</button>") +
          ("<button class=\"btn tiny\" onclick=\"resolveSyncConflictPolicy('remote')\">" + escapeHtml(t("Remote wins")) + "</button>") +
          ("<button class=\"btn tiny\" onclick=\"resolveSyncConflictPolicy('newer')\">" + escapeHtml(t("Newer wins")) + "</button>");
        summaryEl.appendChild(bar);
      }
    }
    const list = $('syncPreview');
    if (list) {
      list.innerHTML = '';
      for (const item of result.plan.items) {
        const div = d.createElement('div');
        div.className = 'plan-item ' + item.action;
        if (isActionableSyncItem(item)) {
          div.dataset.syncPath = item.path;
          const cb = d.createElement('input');
          cb.type = 'checkbox';
          cb.className = 'sync-item-check';
          cb.checked = true;
          cb.setAttribute('aria-label', item.path);
          cb.onchange = () => toggleSyncPreviewItem(item.path, cb.checked);
          div.appendChild(cb);
        }
        const actionSpan = d.createElement('span');
        actionSpan.className = 'plan-action';
        actionSpan.textContent = t(item.action);
        const pathSpan = d.createElement('span');
        pathSpan.className = 'plan-path';
        pathSpan.textContent = item.path;
        const reasonSpan = d.createElement('span');
        reasonSpan.className = 'plan-reason';
        reasonSpan.textContent = translateReason(item.reason);
        div.appendChild(actionSpan);
        div.appendChild(pathSpan);
        div.appendChild(reasonSpan);
        list.appendChild(div);
      }
      if (!result.plan.items.length) {
        list.innerHTML = ("<div class=\"plan-item\">" + escapeHtml(t("Nothing to do: the two directories are in sync.")) + "</div>");
      }
    }
    const previewBox = $('syncPreviewBox');
    if (previewBox) previewBox.style.display = 'block';
    if ((summary['delete-local'] || 0) + (summary['delete-remote'] || 0) > 0) {
      const hintEl = $('syncHint');
      if (hintEl) {
        hintEl.textContent = t("This plan deletes files. In \"both\" mode only files that the record of the previous synchronization proves were removed on the other side are deleted, and nothing is deleted while a conflict is unresolved.");
      }
    }
  }

  async function runSynchronization(): Promise<void> {
    const settings = syncSettings();
    const signatureMatches = state.syncPlan && state.syncPreviewSignature === JSON.stringify(settings);
    if (signatureMatches && state.syncExcludedPaths && state.syncExcludedPaths.size > 0 && state.syncPlan) {
      const actionable = (state.syncPlan.items || []).filter(isActionableSyncItem);
      if (actionable.length > 0 && actionable.every(it => state.syncExcludedPaths.has(it.path))) {
        toast(t('Select at least one item to synchronize.'), true);
        return;
      }
      settings.excluded_paths = Array.from(state.syncExcludedPaths);
    }
    if (settings.delete && !askConfirm(t("Delete obsolete files as part of this synchronization?"))) return;
    let result = await apiPost<SyncRunResponse>('/api/sync/run', settings);
    if (result && result.saf_publication_risk) {
      if (!askConfirm(t("Android granted folders cannot guarantee no-overwrite during concurrent changes. Another file may be overwritten, and interruption may leave a partial document. Continue?"))) return;
      settings.accept_saf_publication_risk = true;
      result = await apiPost<SyncRunResponse>('/api/sync/run', settings);
    }
    if (result && result.staged_publish_risk) {
      if (!askConfirm(t("Publishing over SFTP, SCP, SSH or FTP replaces existing files through the server's staged mode; another file may be overwritten. Continue?"))) return;
      settings.accept_staged_publish_risk = true;
      result = await apiPost<SyncRunResponse>('/api/sync/run', settings);
    }
    if (result.success) {
      closeModal('syncModal');
      switchTab('queue');
      refreshQueue();
      toast(t("Synchronization queued."));
    } else {
      toast(errorMessage(result.error, t("Cannot queue the synchronization.")), true);
    }
  }

  return {
    openSynchronize,
    syncModeChanged,
    syncMirrorChanged,
    isActionableSyncItem,
    syncPermissionsChanged,
    syncSettings,
    resolveSyncConflictPolicy,
    syncUpdatePreviewExclusionDom,
    setAllSyncPreviewItems,
    toggleSyncPreviewItem,
    previewSynchronization,
    runSynchronization,
  };
}

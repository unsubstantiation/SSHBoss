/**
 * Local/remote file and content search plus Keep-Remote-Directory-Up-To-Date
 * controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface SearchMatchEntry {
  name: string;
  path: string;
  is_dir?: boolean;
  size?: number;
  permissions?: string;
  line?: number;
  snippet?: string;
}

export interface SearchTabSummary {
  id: number;
  connected?: boolean;
  is_local?: boolean;
}

export interface SearchAndKudElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  style: { display: string };
  focus(): void;
  appendChild(child: Node): Node;
}

export interface SearchAndKudStateLike {
  local: { path: string; selection: Set<string> };
  remote: { path: string; selection: Set<string> };
}

export interface SearchAndKudDeps {
  $(id: string): SearchAndKudElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  tn(singular: string, plural: string, count: number, params?: Record<string, unknown>): string;
  state: SearchAndKudStateLike;
  activeTab(): SearchTabSummary | null | undefined;
  tabId(): number;
  populateEncodingSelects(): void;
  selectEncoding(id: string, desired: string): void;
  formatBytes(bytes?: number): string;
  escapeHtml(text: unknown): string;
  localParentPath(path: string): string;
  parentPath(path: string): string;
  isSafPath(path: string): boolean;
  loadLocal(path: string): Promise<unknown>;
  loadRemote(path: string): Promise<unknown>;
  renderPane(side: 'local' | 'remote'): void;
  openEditor(
    path: string,
    side: 'local' | 'remote',
    readOnly: boolean,
    requestedEncoding?: string,
    initialLine?: number,
  ): Promise<unknown>;
  transferOptions(): Record<string, unknown>;
  queueWithOverwriteDecision(
    endpoint: string,
    payload: Record<string, unknown>,
    names: string[],
  ): Promise<{ success?: boolean; error?: unknown } | null | undefined>;
  refreshQueue(): unknown;
  switchTab(name: string): void;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  confirmDialog?: (message: string) => boolean;
  clipboard?: { writeText(text: string): Promise<void> } | null;
}

interface SearchApiResponse {
  success?: boolean;
  error?: unknown;
  matches?: SearchMatchEntry[];
  scanned?: number;
  skipped?: number;
  bytes_scanned?: number;
  truncated?: boolean;
}

interface KeepUpToDateResponse {
  success?: boolean;
  error?: unknown;
  saf_publication_risk?: boolean;
}

export function createSearchAndKudController(deps: SearchAndKudDeps) {
  const {
    $,
    t,
    tn,
    state,
    activeTab,
    tabId,
    populateEncodingSelects,
    selectEncoding,
    formatBytes,
    escapeHtml,
    localParentPath,
    parentPath,
    isSafPath,
    loadLocal,
    loadRemote,
    renderPane,
    openEditor,
    transferOptions,
    queueWithOverwriteDecision,
    refreshQueue,
    switchTab,
    openModal,
    closeModal,
    toast,
    errorMessage,
    apiPost,
  } = deps;

  const doc = deps.doc ?? document;
  const confirmUser = deps.confirmDialog ?? ((msg: string) => confirm(msg));
  const getClipboard = () =>
    deps.clipboard !== undefined
      ? deps.clipboard
      : typeof navigator !== 'undefined' && navigator.clipboard
        ? navigator.clipboard
        : null;

  let lastSearchMatches: SearchMatchEntry[] = [];

  function openSearch(target?: string): void {
    populateEncodingSelects();
    const chosen = target === 'local' ? 'local' : 'remote';
    const targetEl = $('searchTarget');
    if (targetEl) targetEl.value = chosen;
    onSearchTargetChange();
    const resultsEl = $('searchResults');
    const summaryEl = $('searchSummary');
    const contentsEl = $('searchContents');
    const textEl = $('searchText');
    const minSizeEl = $('searchMinSize');
    const minUnitEl = $('searchMinSizeUnit');
    const maxSizeEl = $('searchMaxSize');
    const maxUnitEl = $('searchMaxSizeUnit');
    const afterEl = $('searchModifiedAfter');
    const beforeEl = $('searchModifiedBefore');
    if (resultsEl) resultsEl.innerHTML = '';
    if (summaryEl) summaryEl.textContent = t('No search yet.');
    if (contentsEl) contentsEl.checked = false;
    if (textEl) textEl.value = '';
    if (minSizeEl) minSizeEl.value = '';
    if (minUnitEl) minUnitEl.value = '1024';
    if (maxSizeEl) maxSizeEl.value = '';
    if (maxUnitEl) maxUnitEl.value = '1024';
    if (afterEl) afterEl.value = '';
    if (beforeEl) beforeEl.value = '';
    selectEncoding('searchEncoding', 'UTF-8');
    toggleSearchContents();
    openModal('searchModal');
  }

  function onSearchTargetChange(): void {
    const targetEl = $('searchTarget');
    const isLocal = Boolean(targetEl && targetEl.value === 'local');
    const titleEl = $('searchModalTitle');
    if (titleEl) {
      titleEl.textContent = isLocal
        ? t('Search the local directory')
        : t('Search the remote directory');
    }
    const pathEl = $('searchPath');
    if (pathEl) pathEl.value = isLocal ? state.local.path : state.remote.path;
  }

  function toggleSearchContents(): void {
    const contentsEl = $('searchContents');
    const enabled = Boolean(contentsEl && contentsEl.checked);
    const textRow = $('searchTextRow');
    const encRow = $('searchEncodingRow');
    const hintEl = $('searchContentsHint');
    if (textRow) textRow.style.display = enabled ? 'flex' : 'none';
    if (encRow) encRow.style.display = enabled ? 'flex' : 'none';
    if (hintEl) hintEl.style.display = enabled ? 'block' : 'none';
  }

  function parseSearchDateEpoch(rawDate: unknown, endOfDay: boolean): number | null {
    const trimmed = String(rawDate || '').trim();
    if (!trimmed) return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(trimmed);
    if (!m) return NaN;
    const dt = endOfDay
      ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59, 0)
      : new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0);
    const ms = dt.getTime();
    return Number.isFinite(ms) ? Math.max(0, Math.floor(ms / 1000)) : NaN;
  }

  async function runSearch(): Promise<void> {
    const contentsEl = $('searchContents');
    const textEl = $('searchText');
    const searchContents = Boolean(contentsEl && contentsEl.checked);
    const contentQuery = textEl ? textEl.value : '';
    if (searchContents && !contentQuery) {
      toast(t('Enter text to search for.'), true);
      if (textEl) textEl.focus();
      return;
    }
    const minSizeEl = $('searchMinSize');
    const maxSizeEl = $('searchMaxSize');
    const minUnitEl = $('searchMinSizeUnit');
    const maxUnitEl = $('searchMaxSizeUnit');
    const minRaw = (minSizeEl && minSizeEl.value.trim()) || '';
    const maxRaw = (maxSizeEl && maxSizeEl.value.trim()) || '';
    const minMult = Number((minUnitEl && minUnitEl.value) || 1024);
    const maxMult = Number((maxUnitEl && maxUnitEl.value) || 1024);
    let minBytes: number | null = null;
    let maxBytes: number | null = null;
    if (minRaw !== '') {
      const n = Number(minRaw);
      if (!Number.isFinite(n) || n < 0) {
        toast(t('Enter a valid non-negative file size.'), true);
        return;
      }
      minBytes = Math.round(n * minMult);
    }
    if (maxRaw !== '') {
      const n = Number(maxRaw);
      if (!Number.isFinite(n) || n < 0) {
        toast(t('Enter a valid non-negative file size.'), true);
        return;
      }
      maxBytes = Math.round(n * maxMult);
    }
    if (minBytes !== null && maxBytes !== null && minBytes > maxBytes) {
      toast(t('Minimum file size cannot exceed maximum file size.'), true);
      return;
    }
    const afterEl = $('searchModifiedAfter');
    const beforeEl = $('searchModifiedBefore');
    const afterRaw = (afterEl && afterEl.value) || '';
    const beforeRaw = (beforeEl && beforeEl.value) || '';
    const afterEpoch = parseSearchDateEpoch(afterRaw, false);
    const beforeEpoch = parseSearchDateEpoch(beforeRaw, true);
    if (Number.isNaN(afterEpoch) || Number.isNaN(beforeEpoch)) {
      toast(t('Enter a valid modification date.'), true);
      return;
    }
    if (afterEpoch !== null && beforeEpoch !== null && afterEpoch > beforeEpoch) {
      toast(t('Modified-after date cannot be later than modified-before date.'), true);
      return;
    }
    const targetEl = $('searchTarget');
    const isLocal = Boolean(targetEl && targetEl.value === 'local');
    const defaultPath = isLocal ? state.local.path : state.remote.path;
    const pathEl = $('searchPath');
    const patternEl = $('searchPattern');
    const caseEl = $('searchCase');
    const encEl = $('searchEncoding');
    const searchPayload: Record<string, unknown> = {
      tab: tabId(),
      path: (pathEl && pathEl.value) || defaultPath,
      pattern: (patternEl && patternEl.value) || '*',
      case_sensitive: Boolean(caseEl && caseEl.checked),
      search_contents: searchContents,
      content_query: contentQuery,
    };
    if (minBytes !== null) searchPayload.min_size = minBytes;
    if (maxBytes !== null) searchPayload.max_size = maxBytes;
    if (afterEpoch !== null) searchPayload.modified_after = afterEpoch;
    if (beforeEpoch !== null) searchPayload.modified_before = beforeEpoch;
    if (searchContents && encEl && encEl.value) {
      searchPayload.encoding = encEl.value;
    }
    const endpoint = isLocal ? '/api/local/search' : '/api/remote/search';
    const result = await apiPost<SearchApiResponse>(endpoint, searchPayload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot search.')), true);
      return;
    }
    const matches = Array.isArray(result.matches) ? result.matches : [];
    let summary = tn('{count} match', '{count} matches', matches.length);
    if (searchContents) {
      summary += t(', {scanned} file(s) scanned, {skipped} skipped ({size})', {
        scanned: result.scanned || 0,
        skipped: result.skipped || 0,
        size: formatBytes(result.bytes_scanned || 0),
      });
    }
    if (result.truncated) summary += t(' (search limit reached; refine the mask)');
    const summaryEl = $('searchSummary');
    if (summaryEl) summaryEl.textContent = summary;
    lastSearchMatches = matches.slice();
    const list = $('searchResults');
    if (!list) return;
    list.innerHTML = '';
    const requestedEncoding = (searchContents && encEl && encEl.value) || '';
    const navigateToMatch = async (match: SearchMatchEntry) => {
      closeModal('searchModal');
      if (isLocal) {
        await loadLocal(localParentPath(match.path));
        state.local.selection.clear();
        state.local.selection.add(match.name);
        renderPane('local');
      } else {
        const curTab = activeTab();
        const remoteUsesLocal = Boolean(curTab && curTab.is_local) || isSafPath(match.path);
        await loadRemote(remoteUsesLocal ? localParentPath(match.path) : parentPath(match.path));
        state.remote.selection.clear();
        state.remote.selection.add(match.name);
        renderPane('remote');
      }
    };
    for (const match of matches) {
      const div = doc.createElement('div');
      div.className = 'plan-item download';
      const detail = match.snippet
        ? t('Line {line}: {snippet}', { line: match.line, snippet: match.snippet })
        : match.permissions || '';
      div.innerHTML =
        '<span class="plan-action">' +
        (match.is_dir ? 'dir' : formatBytes(match.size)) +
        '</span><span class="plan-path">' +
        escapeHtml(match.path) +
        '</span><span class="plan-reason">' +
        escapeHtml(detail) +
        '</span>';
      const actionBar = doc.createElement('span');
      actionBar.className = 'search-match-actions';
      actionBar.style.cssText = 'display:inline-flex; gap:4px; margin-left:6px; flex-shrink:0;';
      const goBtn = doc.createElement('button');
      goBtn.type = 'button';
      goBtn.className = 'btn tiny';
      goBtn.textContent = t('Go');
      goBtn.onclick = (ev: MouseEvent) => {
        ev.stopPropagation();
        void navigateToMatch(match);
      };
      actionBar.appendChild(goBtn);
      if (!match.is_dir) {
        const viewBtn = doc.createElement('button');
        viewBtn.type = 'button';
        viewBtn.className = 'btn tiny';
        viewBtn.textContent = t('View');
        viewBtn.onclick = (ev: MouseEvent) => {
          ev.stopPropagation();
          closeModal('searchModal');
          void openEditor(
            match.path,
            isLocal ? 'local' : 'remote',
            true,
            requestedEncoding,
            match.line,
          );
        };
        actionBar.appendChild(viewBtn);
        const editBtn = doc.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn tiny';
        editBtn.textContent = t('Edit');
        editBtn.onclick = (ev: MouseEvent) => {
          ev.stopPropagation();
          closeModal('searchModal');
          void openEditor(
            match.path,
            isLocal ? 'local' : 'remote',
            false,
            requestedEncoding,
            match.line,
          );
        };
        actionBar.appendChild(editBtn);
      }
      div.appendChild(actionBar);
      const extraBar = doc.createElement('span');
      extraBar.className = 'search-match-extra-actions';
      extraBar.style.cssText = 'display:inline-flex; gap:4px; margin-left:4px; flex-shrink:0;';
      if (!match.is_dir) {
        const xferBtn = doc.createElement('button');
        xferBtn.type = 'button';
        xferBtn.className = 'btn tiny';
        xferBtn.textContent = t(isLocal ? 'Upload' : 'Download');
        xferBtn.onclick = (ev: MouseEvent) => {
          ev.stopPropagation();
          void transferSearchMatch(match, isLocal);
        };
        extraBar.appendChild(xferBtn);
      }
      const copyPathBtn = doc.createElement('button');
      copyPathBtn.type = 'button';
      copyPathBtn.className = 'btn tiny';
      copyPathBtn.textContent = t('Copy path');
      copyPathBtn.onclick = (ev: MouseEvent) => {
        ev.stopPropagation();
        void copySearchMatchPath(match.path);
      };
      extraBar.appendChild(copyPathBtn);
      div.appendChild(extraBar);
      div.ondblclick = async () => navigateToMatch(match);
      list.appendChild(div);
    }
  }

  async function transferSearchMatch(match: SearchMatchEntry, isLocal: boolean): Promise<void> {
    const tab = activeTab();
    if (!tab || !tab.connected) {
      toast(t('Not connected.'), true);
      return;
    }
    const endpoint = isLocal ? '/api/transfer/upload' : '/api/transfer/download';
    const remoteUsesLocal = Boolean(tab.is_local) || isSafPath(match.path);
    const srcParent = isLocal
      ? localParentPath(match.path)
      : remoteUsesLocal
        ? localParentPath(match.path)
        : parentPath(match.path);
    const payload = Object.assign(
      {
        tab: tab.id,
        names: [match.name],
        local_dir: isLocal ? srcParent : state.local.path,
        remote_dir: isLocal ? state.remote.path : srcParent,
      },
      transferOptions(),
    );
    const res = await queueWithOverwriteDecision(endpoint, payload, [match.name]);
    if (res && res.success) {
      toast(tn('{count} transfer queued.', '{count} transfers queued.', 1));
      refreshQueue();
    } else if (res && res.error) {
      toast(errorMessage(res.error, t('Cannot queue the transfer.')), true);
    }
  }

  async function copySearchMatchPath(pathText: string): Promise<void> {
    if (!pathText) return;
    let copied = false;
    try {
      const clip = getClipboard();
      if (clip) {
        await clip.writeText(pathText);
        copied = true;
      }
    } catch (_) {
      copied = false;
    }
    toast(copied ? t('Copied path to clipboard.') : pathText, !copied);
  }

  async function copySearchResultsManifest(): Promise<void> {
    if (!lastSearchMatches.length) {
      toast(t('No search results to copy.'), true);
      return;
    }
    const lines = lastSearchMatches
      .map((m) => (m.snippet ? m.path + ':' + m.line + ': ' + m.snippet : m.path))
      .join('\n');
    let copied = false;
    try {
      const clip = getClipboard();
      if (clip) {
        await clip.writeText(lines);
        copied = true;
      }
    } catch (_) {
      copied = false;
    }
    toast(
      copied ? t('Copied search results to clipboard.') : t('Cannot copy search results.'),
      !copied,
    );
  }

  function kudPermissionsChanged(): void {
    const sel = $('kudPermissions');
    const oct = $('kudPermissionsOctal');
    if (!sel || !oct) return;
    oct.style.display = sel.value === 'mode' ? '' : 'none';
  }

  function openKeepUpToDate(): void {
    const tab = activeTab();
    if (!tab || !tab.connected) {
      toast(t('Not connected.'), true);
      return;
    }
    const localEl = $('kudLocal');
    const remoteEl = $('kudRemote');
    const maskEl = $('kudMask');
    const modeEl = $('kudTransferMode');
    const speedEl = $('kudSpeed');
    const permEl = $('kudPermissions');
    const octEl = $('kudPermissionsOctal');
    const preserveEl = $('kudPreserveTime');
    const delEl = $('kudDelete');
    const contEl = $('kudContinueOnError');
    const intervalEl = $('kudInterval');
    const countEl = $('kudCount');
    if (localEl) localEl.value = state.local.path;
    if (remoteEl) remoteEl.value = state.remote.path;
    if (maskEl) maskEl.value = '';
    if (modeEl) modeEl.value = 'binary';
    if (speedEl) speedEl.value = '';
    if (permEl) permEl.value = '';
    if (octEl) octEl.value = '0644';
    kudPermissionsChanged();
    if (preserveEl) preserveEl.checked = true;
    if (delEl) delEl.checked = false;
    if (contEl) contEl.checked = false;
    if (intervalEl) intervalEl.value = '0';
    if (countEl) countEl.value = '0';
    openModal('keepUpToDateModal');
  }

  async function startKeepUpToDate(): Promise<void> {
    const tab = activeTab();
    if (!tab || !tab.connected) {
      toast(t('Not connected.'), true);
      return;
    }
    const localEl = $('kudLocal');
    const remoteEl = $('kudRemote');
    const maskEl = $('kudMask');
    const intervalEl = $('kudInterval');
    const countEl = $('kudCount');
    const localDir = localEl ? localEl.value.trim() : '';
    const remoteDir = remoteEl ? remoteEl.value.trim() : '';
    if (!localDir || !remoteDir) {
      toast(t('Both directories are required.'), true);
      return;
    }
    const payload: Record<string, unknown> = {
      tab: tab.id,
      local_dir: localDir,
      remote_dir: remoteDir,
      filemask: maskEl ? maskEl.value.trim() : '',
      interval: parseInt(intervalEl ? intervalEl.value : '0', 10) || 0,
      count: parseInt(countEl ? countEl.value : '0', 10) || 0,
    };
    const modeEl = $('kudTransferMode');
    if (modeEl) payload.transfer = modeEl.value;
    const speedEl = $('kudSpeed');
    const kudSpeed = parseInt((speedEl && speedEl.value) || '0', 10) || 0;
    if (kudSpeed > 0) payload.speed = kudSpeed;
    const permEl = $('kudPermissions');
    const permMode = (permEl && permEl.value) || '';
    if (permMode === 'default') {
      payload.permissions = 'default';
    } else if (permMode === 'mode') {
      const octEl = $('kudPermissionsOctal');
      const oct = ((octEl && octEl.value) || '').trim();
      if (!/^[0-7]{3,4}$/.test(oct)) {
        toast(t('Enter a valid 3- or 4-digit octal permission mode (e.g. 0644).'), true);
        return;
      }
      payload.permissions = oct;
    }
    const preserveEl = $('kudPreserveTime');
    if (preserveEl) payload.preserve_time = preserveEl.checked;
    const delEl = $('kudDelete');
    if (delEl && delEl.checked) payload.delete = true;
    const contEl = $('kudContinueOnError');
    if (contEl && contEl.checked) payload.continue_on_error = true;
    let result = await apiPost<KeepUpToDateResponse>('/api/transfer/keepuptodate', payload);
    if (result && result.saf_publication_risk) {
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
      result = await apiPost<KeepUpToDateResponse>('/api/transfer/keepuptodate', payload);
    }
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot start watching the directory.')), true);
      return;
    }
    closeModal('keepUpToDateModal');
    switchTab('queue');
    refreshQueue();
    toast(t('Watching the local directory; changes are copied as they happen.'));
  }

  return {
    openSearch,
    onSearchTargetChange,
    toggleSearchContents,
    parseSearchDateEpoch,
    runSearch,
    transferSearchMatch,
    copySearchMatchPath,
    copySearchResultsManifest,
    kudPermissionsChanged,
    openKeepUpToDate,
    startKeepUpToDate,
  };
}

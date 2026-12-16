/**
 * Named workspaces and directory bookmarks controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import {
  hostConfirm,
  hostDocument,
  hostPrompt,
  type ConfirmDialog,
  type PromptDialog,
} from '../platform/host-deps.js';

export type BookmarkScopeSide = 'local' | 'remote' | 'both';

export interface WorkspaceTabSummary {
  site?: string;
  name?: string;
}

export interface WorkspaceEntry {
  name: string;
  tab_count: number;
  tabs?: WorkspaceTabSummary[];
}

export interface BookmarkEntry {
  name: string;
  path?: string;
  local_path?: string;
  remote_path?: string;
}

export interface HostKeyChallengeSummary {
  fingerprint?: string;
  [key: string]: unknown;
}

export interface WorkspacesBookmarksElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  classList: { contains(token: string): boolean };
  appendChild(child: Node): Node;
}

export interface WorkspacesBookmarksStateLike {
  workspaces: WorkspaceEntry[];
  activeTab: number | null;
  local: { path: string };
  remote: { path: string };
}

export interface WorkspacesBookmarksDeps {
  $(id: string): WorkspacesBookmarksElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  tn(singular: string, plural: string, count: number, params?: Record<string, unknown>): string;
  sideLabel(side: string): string;
  state: WorkspacesBookmarksStateLike;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  refreshStatus(): Promise<unknown>;
  refreshPanes(side?: string | null): Promise<unknown>;
  refreshQueue(): unknown;
  loadLocal(path: string): Promise<unknown>;
  loadRemote(path: string): Promise<unknown>;
  automaticChallenges: HostKeyChallengeSummary[];
  showNextAutomaticChallenge(): void;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  promptDialog?: PromptDialog;
  confirmDialog?: ConfirmDialog;
}

interface WorkspacesListResponse {
  workspaces?: WorkspaceEntry[];
  file?: string;
}

interface WorkspaceMutationResponse {
  success?: boolean;
  exists?: boolean;
  error?: unknown;
  active_tab?: number | null;
  opened?: unknown[];
  failed?: Array<{ name: string; error?: string }>;
  challenges?: HostKeyChallengeSummary[];
}

interface BookmarksResponse {
  success?: boolean;
  error?: unknown;
  bookmarks?: BookmarkEntry[];
}

export function createWorkspacesBookmarksController(deps: WorkspacesBookmarksDeps) {
  const {
    $,
    t,
    tn,
    sideLabel,
    state,
    openModal,
    closeModal,
    toast,
    errorMessage,
    refreshStatus,
    refreshPanes,
    refreshQueue,
    loadLocal,
    loadRemote,
    automaticChallenges,
    showNextAutomaticChallenge,
    apiGet,
    apiPost,
  } = deps;

  const doc = hostDocument(deps.doc);
  const promptUser = hostPrompt(deps.promptDialog);
  const confirmUser = hostConfirm(deps.confirmDialog);

  let bookmarkSide: BookmarkScopeSide = 'local';
  let cachedBookmarks: BookmarkEntry[] = [];

  function renderWorkspaces(): void {
    const list = $('workspaceList');
    if (!list) return;
    list.innerHTML = '';
    if (!state.workspaces.length) {
      const empty = doc.createElement('div');
      empty.className = 'hint';
      empty.textContent = t('No stored workspaces.');
      list.appendChild(empty);
      return;
    }
    for (const workspace of state.workspaces) {
      const row = doc.createElement('div');
      row.className = 'site-item';
      const label = doc.createElement('span');
      label.textContent = t('{name} ({count} tab(s))', {
        name: workspace.name,
        count: workspace.tab_count,
      });
      if (Array.isArray(workspace.tabs) && workspace.tabs.length) {
        const tabSummary = workspace.tabs
          .map((item) => item.site || item.name || '')
          .filter(Boolean)
          .join(', ');
        if (tabSummary) label.title = tabSummary;
      }
      row.appendChild(label);
      const open = doc.createElement('button');
      open.className = 'btn tiny';
      open.textContent = t('Open');
      open.addEventListener('click', () => {
        void openWorkspace(workspace.name);
      });
      row.appendChild(open);
      const rename = doc.createElement('button');
      rename.className = 'btn tiny';
      rename.textContent = t('Rename');
      rename.addEventListener('click', () => {
        void renameWorkspace(workspace.name);
      });
      row.appendChild(rename);
      const remove = doc.createElement('button');
      remove.className = 'btn tiny';
      remove.textContent = t('Delete');
      remove.addEventListener('click', () => {
        void deleteWorkspace(workspace.name);
      });
      row.appendChild(remove);
      list.appendChild(row);
    }
  }

  async function loadWorkspaces(): Promise<WorkspacesListResponse> {
    const data = await apiGet<WorkspacesListResponse>('/api/workspaces');
    state.workspaces = (data && data.workspaces) || [];
    renderWorkspaces();
    const statusEl = $('workspaceStatus');
    if (data && data.file && statusEl) {
      statusEl.textContent = data.file;
    }
    return data;
  }

  async function openWorkspaces(): Promise<void> {
    await loadWorkspaces();
    openModal('workspacesModal');
  }

  async function saveWorkspaceNamed(rawName: unknown): Promise<boolean> {
    const name = String(rawName || '').trim();
    if (!name) {
      toast(t('A workspace name is required.'), true);
      return false;
    }
    let result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/save', { name });
    if (!result.success && result.exists) {
      if (!confirmUser(t('A workspace named "{name}" already exists. Overwrite it?', { name }))) {
        return false;
      }
      result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/save', {
        name,
        overwrite: true,
      });
    }
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot save the workspace.')), true);
      return false;
    }
    toast(t('Saved workspace "{name}".', { name }));
    const nameInput = $('workspaceName');
    if (nameInput) nameInput.value = '';
    await loadWorkspaces();
    return true;
  }

  async function saveWorkspacePrompt(): Promise<void> {
    const name = promptUser(t('Workspace name:'));
    if (name === null) return;
    await saveWorkspaceNamed(name);
  }

  async function saveWorkspaceFromModal(): Promise<void> {
    const nameInput = $('workspaceName');
    await saveWorkspaceNamed(nameInput ? nameInput.value : '');
  }

  async function openWorkspace(name: string): Promise<void> {
    const workspace = state.workspaces.find((item) => item.name === name);
    const count = workspace ? workspace.tab_count : 0;
    const closeExistingEl = $('workspaceCloseExisting');
    const closeExisting = Boolean(closeExistingEl && closeExistingEl.checked);
    const question = closeExisting
      ? t(
          'Open the workspace "{name}" and close current tabs? Its {count} tab(s) will replace the open tabs.',
          { name, count },
        )
      : t(
          'Open the workspace "{name}"? Its {count} tab(s) will be opened in addition to the current tabs.',
          { name, count },
        );
    if (!confirmUser(question)) {
      return;
    }
    const payload = closeExisting ? { name, close_existing: true } : { name };
    const result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/open', payload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot open the workspace.')), true);
      return;
    }
    await refreshStatus();
    if (result.active_tab !== null && result.active_tab !== undefined) {
      state.activeTab = result.active_tab;
    }
    await refreshPanes(null);
    refreshQueue();
    const challenges = Array.isArray(result.challenges) ? result.challenges : [];
    for (const challenge of challenges) {
      if (challenge && challenge.fingerprint) automaticChallenges.push(challenge);
    }
    showNextAutomaticChallenge();
    const failedList = result.failed || [];
    const failed = failedList.length;
    if (challenges.length > 0 && failed === 0) {
      toast(
        t('Opened {count} workspace tab(s); {pending} awaiting host-key verification.', {
          count: (result.opened || []).length,
          pending: challenges.length,
        }),
      );
    } else {
      toast(
        t('Opened {count} workspace tab(s); {failed} could not be opened.', {
          count: (result.opened || []).length,
          failed,
        }),
        failed > 0,
      );
    }
    const statusEl = $('workspaceStatus');
    if (failed && statusEl) {
      statusEl.textContent = t('Could not open: {names}', {
        names: failedList
          .map((item) => (item.error ? `${item.name}: ${item.error}` : item.name))
          .join('; '),
      });
    }
  }

  async function renameWorkspace(oldName: string): Promise<void> {
    const nextRaw = promptUser(t('Rename workspace "{name}" to:', { name: oldName }), oldName);
    if (nextRaw === null) return;
    const next = nextRaw.trim();
    if (!next || next === oldName) return;
    let result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/rename', {
      old_name: oldName,
      new_name: next,
    });
    if (!result.success && result.exists) {
      if (!confirmUser(t('A workspace named "{name}" already exists. Overwrite it?', { name: next }))) {
        return;
      }
      result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/rename', {
        old_name: oldName,
        new_name: next,
        overwrite: true,
      });
    }
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot rename the workspace.')), true);
      return;
    }
    toast(t('Renamed workspace to "{name}".', { name: next }));
    await loadWorkspaces();
  }

  async function deleteWorkspace(name: string): Promise<void> {
    if (!confirmUser(t('Delete the workspace "{name}"?', { name }))) return;
    const result = await apiPost<WorkspaceMutationResponse>('/api/workspaces/delete', { name });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot delete the workspace.')), true);
      return;
    }
    await loadWorkspaces();
  }

  async function openBookmarks(side?: string): Promise<void> {
    bookmarkSide = side === 'remote' || side === 'both' ? side : 'local';
    const scopeSel = $('bookmarkScopeSelect');
    if (scopeSel) scopeSel.value = bookmarkSide;
    const searchInput = $('bookmarkSearchInput');
    if (searchInput) searchInput.value = '';
    const statusEl = $('bookmarkStatus');
    if (statusEl) statusEl.textContent = '';
    const data = await apiGet<BookmarksResponse>(
      '/api/bookmarks?side=' + encodeURIComponent(bookmarkSide),
    );
    if (!data.success) {
      toast(errorMessage(data.error, t('Cannot read the bookmarks.')), true);
      return;
    }
    cachedBookmarks = Array.isArray(data.bookmarks) ? data.bookmarks.slice() : [];
    renderBookmarks(cachedBookmarks);
    openModal('bookmarksModal');
  }

  function filterBookmarksView(): void {
    renderBookmarks(cachedBookmarks);
  }

  async function reorderBookmark(
    side: BookmarkScopeSide,
    name: string,
    direction: 'up' | 'down',
  ): Promise<void> {
    const result = await apiPost<BookmarksResponse>('/api/bookmarks/reorder', {
      side,
      name,
      direction,
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot reorder the bookmark.')), true);
      return;
    }
    if (Array.isArray(result.bookmarks)) {
      cachedBookmarks = result.bookmarks.slice();
      renderBookmarks(cachedBookmarks);
    } else {
      await openBookmarks(side);
    }
  }

  function renderBookmarks(entries: BookmarkEntry[]): void {
    if (Array.isArray(entries)) {
      cachedBookmarks = entries.slice();
    }
    const searchInput = $('bookmarkSearchInput');
    const query = ((searchInput && searchInput.value) || '').trim().toLowerCase();
    const visible = query
      ? entries.filter((entry) => {
          const hay = [entry.name, entry.path, entry.local_path, entry.remote_path]
            .filter(Boolean)
            .join(' ')
            .toLowerCase();
          return hay.includes(query);
        })
      : entries;
    const list = $('bookmarkList');
    if (!list) return;
    list.innerHTML = '';
    if (!visible.length) {
      const empty = doc.createElement('div');
      empty.className = 'site-empty';
      empty.textContent = query ? t('No matching bookmarks.') : t('No bookmarks yet.');
      list.appendChild(empty);
    }
    for (let idx = 0; idx < visible.length; idx++) {
      const entry = visible[idx];
      if (!entry) continue;
      const row = doc.createElement('div');
      row.className = 'site-item';
      const label = doc.createElement('span');
      const summaryText =
        bookmarkSide === 'both'
          ? entry.name + ' — ' + (entry.local_path || '') + ' ⇄ ' + (entry.remote_path || '')
          : entry.name + ' — ' + (entry.path || '');
      label.textContent = summaryText;
      label.title =
        bookmarkSide === 'both'
          ? (entry.local_path || '') + ' ⇄ ' + (entry.remote_path || '')
          : entry.path || '';
      row.appendChild(label);
      const go = doc.createElement('button');
      go.className = 'btn tiny';
      go.textContent = t('Go');
      go.addEventListener('click', () => {
        void goBookmark(bookmarkSide, bookmarkSide === 'both' ? entry : entry.path || '');
      });
      row.appendChild(go);
      if (!query && visible.length > 1) {
        const upBtn = doc.createElement('button');
        upBtn.className = 'btn tiny';
        upBtn.textContent = t('Move up');
        upBtn.disabled = idx === 0;
        upBtn.addEventListener('click', () => {
          void reorderBookmark(bookmarkSide, entry.name, 'up');
        });
        row.appendChild(upBtn);
        const downBtn = doc.createElement('button');
        downBtn.className = 'btn tiny';
        downBtn.textContent = t('Move down');
        downBtn.disabled = idx === visible.length - 1;
        downBtn.addEventListener('click', () => {
          void reorderBookmark(bookmarkSide, entry.name, 'down');
        });
        row.appendChild(downBtn);
      }
      const rename = doc.createElement('button');
      rename.className = 'btn tiny';
      rename.textContent = t('Rename');
      rename.addEventListener('click', () => {
        void renameBookmark(bookmarkSide, entry);
      });
      row.appendChild(rename);
      const remove = doc.createElement('button');
      remove.className = 'btn tiny';
      remove.textContent = t('Delete');
      remove.addEventListener('click', () => {
        void deleteBookmark(bookmarkSide, entry.name);
      });
      row.appendChild(remove);
      list.appendChild(row);
    }
    const statusEl = $('bookmarkStatus');
    if (statusEl) {
      if (bookmarkSide === 'both') {
        statusEl.textContent = tn(
          '{count} paired bookmark.',
          '{count} paired bookmarks.',
          entries.length,
          { count: entries.length },
        );
      } else {
        statusEl.textContent = tn(
          '{count} bookmark in the {side} panel.',
          '{count} bookmarks in the {side} panel.',
          entries.length,
          { count: entries.length, side: sideLabel(bookmarkSide) },
        );
      }
    }
  }

  async function addBookmark(side?: string): Promise<void> {
    if (side === 'both') {
      const localPath = state.local.path;
      const remotePath = state.remote.path;
      if (!localPath || !remotePath) {
        toast(t('Open directories in both panels before saving a paired bookmark.'), true);
        return;
      }
      const defaultName =
        (localPath.split(/[\\/]/).filter(Boolean).pop() || 'local') +
        ' ⇄ ' +
        (remotePath.split('/').filter(Boolean).pop() || 'remote');
      const name = promptUser(t('Bookmark name:'), defaultName);
      if (name === null) return;
      const result = await apiPost<BookmarksResponse>('/api/bookmarks/save', {
        side: 'both',
        name,
        local_path: localPath,
        remote_path: remotePath,
      });
      if (!result.success) {
        toast(errorMessage(result.error, t('Cannot save the bookmark.')), true);
        return;
      }
      toast(t('Saved the bookmark "{name}".', { name: name.trim() }));
      const modal = $('bookmarksModal');
      if (modal && modal.classList.contains('open')) {
        await openBookmarks('both');
      }
      return;
    }
    const target: 'local' | 'remote' = side === 'remote' ? 'remote' : 'local';
    const path = target === 'remote' ? state.remote.path : state.local.path;
    if (!path) {
      toast(t('Open a directory in the {side} panel first.', { side: sideLabel(target) }), true);
      return;
    }
    const name = promptUser(t('Bookmark name:'), path);
    if (name === null) return;
    const result = await apiPost<BookmarksResponse>('/api/bookmarks/save', {
      side: target,
      name,
      path,
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot save the bookmark.')), true);
      return;
    }
    toast(t('Saved the bookmark "{name}".', { name: name.trim() }));
    const modal = $('bookmarksModal');
    if (modal && modal.classList.contains('open')) {
      await openBookmarks(target);
    }
  }

  async function renameBookmark(side: BookmarkScopeSide, entry: BookmarkEntry): Promise<void> {
    if (!entry || !entry.name) return;
    const nextName = promptUser(t('New bookmark name:'), entry.name);
    if (!nextName || !nextName.trim() || nextName.trim() === entry.name) return;
    const payload =
      side === 'both'
        ? {
            side: 'both',
            old_name: entry.name,
            name: nextName.trim(),
            local_path: entry.local_path,
            remote_path: entry.remote_path,
          }
        : {
            side,
            old_name: entry.name,
            name: nextName.trim(),
            path: entry.path,
          };
    const result = await apiPost<BookmarksResponse>('/api/bookmarks/save', payload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot save the bookmark.')), true);
      return;
    }
    await openBookmarks(side);
  }

  async function deleteBookmark(side: BookmarkScopeSide, name: string): Promise<void> {
    if (!confirmUser(t('Delete the bookmark "{name}"?', { name }))) return;
    const result = await apiPost<BookmarksResponse>('/api/bookmarks/delete', { side, name });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot delete the bookmark.')), true);
      return;
    }
    await openBookmarks(side);
  }

  async function goBookmark(
    side: BookmarkScopeSide,
    targetValue: BookmarkEntry | string,
  ): Promise<void> {
    closeModal('bookmarksModal');
    if (side === 'both') {
      const pair = typeof targetValue === 'object' && targetValue !== null ? targetValue : null;
      if (pair && pair.local_path) await loadLocal(pair.local_path);
      if (pair && pair.remote_path) await loadRemote(pair.remote_path);
    } else if (side === 'remote') {
      await loadRemote(String(targetValue));
    } else {
      await loadLocal(String(targetValue));
    }
  }

  return {
    renderWorkspaces,
    loadWorkspaces,
    openWorkspaces,
    saveWorkspaceNamed,
    saveWorkspacePrompt,
    saveWorkspaceFromModal,
    openWorkspace,
    renameWorkspace,
    deleteWorkspace,
    openBookmarks,
    filterBookmarksView,
    reorderBookmark,
    renderBookmarks,
    addBookmark,
    renameBookmark,
    deleteBookmark,
    goBookmark,
  };
}

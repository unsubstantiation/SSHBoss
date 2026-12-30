import { thrownMessage } from '../platform/errors.js';
import { joinPath } from '../platform/paths.js';
import type { TransportClient } from '../transport/client.js';
import type { LocalListResponse, LocalRootEntry } from '../types/api.js';

/**
 * Folder picker for the plain directory text fields (Site Manager local
 * dirs, the Keep-up-to-date local dir, search start folder, X2Go shared
 * folders), which used to be type-only.
 *
 * Where the shell can grant Android SAF trees, the system picker runs and
 * the granted root's path fills the field. Everywhere else the picker
 * browses through the same local listing API the panes use, so posix,
 * drive, UNC and SAF roots all navigate identically; the chosen folder is
 * written back as the pane-style path the field already stores (or handed
 * to a callback, for flows like the new-local-tab prompt that have no
 * field). The fields themselves stay editable text.
 */
export interface FolderPickerDeps {
  doc: Document;
  transport: TransportClient;
  t(message: string): string;
  openModal(id: string): void;
  closeModal(id: string): void;
  /**
   * The shell's Android folder grant, resolved per pick: a grant function
   * when this shell can open the system picker, `null` to browse in-page.
   */
  requestAndroidFolder?: () => (() => Promise<LocalRootEntry | null>) | null;
  onError?(message: string): void;
}

export interface PickDirectoryOptions {
  /** Append the chosen folder to the field's list instead of replacing it (X2Go shared folders). */
  appendSeparator?: string;
}

const SAF_GRANT_SENTINEL = '__sshboss_grant_folder_access__';
const MODAL_ID = 'folderPickerModal';

export function createFolderPicker(deps: FolderPickerDeps) {
  const { doc, transport, t, openModal, closeModal } = deps;
  let targetInput: HTMLInputElement | null = null;
  let appendSeparator: string | null = null;
  let chooseCallback: ((path: string) => void) | null = null;
  let currentPath = '';
  let history: string[] = [];
  let roots: LocalRootEntry[] = [];
  let bound = false;
  let ticket = 0;

  function byId<T extends HTMLElement = HTMLElement>(id: string): T | null {
    return doc.getElementById(id) as T | null;
  }

  function setStatus(message: string): void {
    const status = byId('folderPickerStatus');
    if (status) status.textContent = message;
  }

  function commitValue(path: string): void {
    if (!targetInput) return;
    const existing = targetInput.value.trim();
    targetInput.value = appendSeparator && existing
      ? `${existing}${existing.endsWith(appendSeparator) ? '' : appendSeparator}${path}`
      : path;
    const view = doc.defaultView;
    if (view) {
      targetInput.dispatchEvent(new view.Event('input', { bubbles: true }));
      targetInput.dispatchEvent(new view.Event('change', { bubbles: true }));
    }
  }

  function resetPickState(): void {
    targetInput = null;
    appendSeparator = null;
    chooseCallback = null;
  }

  /* Mirrors the root switcher's containment rules, trimmed to picking. */
  function matchesRoot(path: string, rootPath: string): boolean {
    if (!path || !rootPath) return false;
    if (path === rootPath) return true;
    const clean = (value: string) => value.replace(/[/\\]+$/, '');
    const cur = clean(path);
    const root = clean(rootPath);
    if (root.startsWith('content://')) {
      return cur === root || cur.startsWith(`${root}/`);
    }
    if (root === '/') return cur.startsWith('/');
    if (/^[A-Za-z]:$/.test(root)) {
      const drive = root.toLowerCase();
      const normCur = cur.replace(/\\/g, '/').toLowerCase();
      return normCur === drive || normCur.startsWith(`${drive}/`);
    }
    const isWindowsRoot = /^[A-Za-z]:[/\\]/.test(rootPath);
    const norm = (value: string) => (isWindowsRoot ? value.toLowerCase() : value)
      .replace(/\\/g, '/').replace(/[/\\]+$/, '');
    const normCur = norm(path);
    const normRoot = norm(rootPath);
    return normCur === normRoot || normCur.startsWith(`${normRoot}/`);
  }

  function containingRootIndex(path: string): number {
    let best = -1;
    let bestLength = -1;
    roots.forEach((root, index) => {
      if (!matchesRoot(path, root.path)) return;
      const length = root.path.replace(/[/\\]+$/, '').length;
      if (length > bestLength) {
        bestLength = length;
        best = index;
      }
    });
    return best;
  }

  function renderRoots(): void {
    const select = byId<HTMLSelectElement>('folderPickerRoot');
    if (!select) return;
    select.replaceChildren();
    const active = containingRootIndex(currentPath);
    roots.forEach((root, index) => {
      const option = doc.createElement('option');
      option.value = root.path;
      option.textContent = root.read_only
        ? `${root.label}${t(' · read-only')}`
        : root.label;
      option.selected = index === active;
      select.append(option);
    });
    if (deps.requestAndroidFolder?.()) {
      const grant = doc.createElement('option');
      grant.value = SAF_GRANT_SENTINEL;
      grant.textContent = t('+ Grant Folder Access…');
      select.append(grant);
    }
  }

  function render(entries: LocalListResponse['entries']): void {
    const pathEl = byId('folderPickerPath');
    if (pathEl) pathEl.textContent = currentPath;
    renderRoots();
    const up = byId<HTMLButtonElement>('folderPickerUpBtn');
    if (up) up.disabled = history.length < 2;
    const list = byId('folderPickerList');
    if (!list) return;
    list.replaceChildren();
    const folders = (entries ?? []).filter(entry => entry.is_dir);
    if (folders.length === 0) {
      const empty = doc.createElement('div');
      empty.className = 'folder-picker-empty';
      empty.textContent = t('No subfolders');
      list.append(empty);
      return;
    }
    for (const entry of folders) {
      const row = doc.createElement('button');
      row.type = 'button';
      row.className = 'folder-picker-row';
      row.textContent = entry.name;
      const destination = joinPath(currentPath, entry.name);
      row.addEventListener('click', () => { void navigate(destination, true); });
      list.append(row);
    }
  }

  async function navigate(path: string, push: boolean): Promise<void> {
    const mine = ++ticket;
    try {
      const listing = await transport.get<LocalListResponse>(
        `/api/local/list?path=${encodeURIComponent(path)}`,
      );
      if (mine !== ticket) return;
      currentPath = listing.path || path;
      if (push) {
        history.push(currentPath);
      } else if (history.length > 0) {
        history[history.length - 1] = currentPath;
      }
      setStatus('');
      render(listing.entries ?? []);
    } catch (error) {
      if (mine !== ticket) return;
      setStatus(t('Cannot read the directory.'));
      deps.onError?.(thrownMessage(error));
    }
  }

  async function goUp(): Promise<void> {
    if (history.length < 2) return;
    history.pop();
    const previous = history[history.length - 1];
    if (previous !== undefined) await navigate(previous, false);
  }

  async function loadRoots(): Promise<void> {
    try {
      const res = await transport.get<{ roots?: LocalRootEntry[] }>('/api/local/roots');
      roots = Array.isArray(res?.roots) ? res.roots : [];
    } catch (error) {
      roots = [];
      setStatus(t('Cannot read the directory.'));
      deps.onError?.(thrownMessage(error));
    }
    renderRoots();
  }

  async function handleRootChange(): Promise<void> {
    const select = byId<HTMLSelectElement>('folderPickerRoot');
    if (!select) return;
    const chosen = select.value;
    if (chosen === SAF_GRANT_SENTINEL) {
      const grant = deps.requestAndroidFolder?.();
      if (!grant) {
        renderRoots();
        return;
      }
      let granted: LocalRootEntry | null = null;
      try {
        granted = await grant();
      } catch (error) {
        setStatus(t('Cannot read the directory.'));
        deps.onError?.(thrownMessage(error));
        renderRoots();
        return;
      }
      if (!granted) {
        renderRoots();
        return;
      }
      await loadRoots();
      history = [];
      await navigate(granted.path, true);
      return;
    }
    if (chosen) {
      history = [];
      await navigate(chosen, true);
    }
  }

  function choose(): void {
    const callback = chooseCallback;
    if (currentPath) {
      if (callback) callback(currentPath);
      else commitValue(currentPath);
    }
    closeModal(MODAL_ID);
    resetPickState();
  }

  function bind(): void {
    if (bound) return;
    bound = true;
    byId('folderPickerRoot')?.addEventListener('change', () => { void handleRootChange(); });
    byId('folderPickerUpBtn')?.addEventListener('click', () => { void goUp(); });
    byId('folderPickerChooseBtn')?.addEventListener('click', choose);
  }

  /* The granted tree's path, or `null` when the system picker was cancelled. */
  async function grantPath(grant: () => Promise<LocalRootEntry | null>): Promise<string | null> {
    try {
      const root = await grant();
      return root ? root.path : null;
    } catch (error) {
      deps.onError?.(thrownMessage(error));
      return null;
    }
  }

  async function openBrowser(initialPath: string): Promise<void> {
    openModal(MODAL_ID);
    setStatus('');
    history = [];
    currentPath = '';
    await loadRoots();
    await navigate(initialPath.trim(), true);
  }

  async function pickLocalDirectory(
    input: HTMLInputElement,
    options?: PickDirectoryOptions,
  ): Promise<void> {
    bind();
    targetInput = input;
    appendSeparator = options?.appendSeparator ?? null;
    chooseCallback = null;
    const grant = deps.requestAndroidFolder?.() ?? null;
    if (grant) {
      // The system picker is authoritative here: a cancellation must not
      // fall through to the in-page browser.
      const path = await grantPath(grant);
      if (path) commitValue(path);
      resetPickState();
      return;
    }
    await openBrowser(input.value);
  }

  /**
   * Pick a folder for a caller with no field to fill (the new-local-tab
   * flow): the callback receives the chosen path; cancelling the picker
   * never calls it.
   */
  async function pickLocalDirectoryPath(
    initialPath: string,
    onChoose: (path: string) => void,
  ): Promise<void> {
    bind();
    targetInput = null;
    appendSeparator = null;
    chooseCallback = onChoose;
    const grant = deps.requestAndroidFolder?.() ?? null;
    if (grant) {
      const path = await grantPath(grant);
      const callback = chooseCallback;
      resetPickState();
      if (path && callback) callback(path);
      return;
    }
    await openBrowser(initialPath);
  }

  return { pickLocalDirectory, pickLocalDirectoryPath };
}

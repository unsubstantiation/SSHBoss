/**
 * Built-in CodeMirror editor dialog, encoding retry, polling, save/save-as,
 * and external editor synchronization controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import {
  hostConfirm,
  hostDocument,
  hostPrompt,
  hostWindow,
  type ConfirmDialog,
  type PromptDialog,
} from '../platform/host-deps.js';
import { makeToastError } from '../platform/host-deps.js';
import { encodePath, isSafPath, joinPath, localParentPath, parentPath } from '../platform/paths.js';

export type EditorPaneSide = 'local' | 'remote';

export interface EditorOptionElementLike {
  value: string;
}

export interface EditorElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  hidden: boolean;
  textContent: string | null;
  innerHTML: string;
  style: { display: string };
  classList: { contains(token: string): boolean };
  options: ArrayLike<EditorOptionElementLike>;
  appendChild(child: Node): Node;
}

export interface EditorDocumentState {
  path: string;
  side: EditorPaneSide;
  readOnly: boolean;
  isNew: boolean;
  content: string;
  original: string;
  baseMtime: number | null;
  baseMtimeNs: string | number | null;
  baseEtag?: string | null;
  baseChecksum?: string | null;
  initialEncoding: string;
  initialEol: string;
  initialBom: boolean;
  hasFormatMetadata: boolean;
  externalId: string | null;
  externalUploadCount: number;
  dirty: boolean;
}

export interface EditorStateLike {
  focusPane: EditorPaneSide;
  supportedEncodings?: string[];
  externalEditorSupported?: boolean;
  editor: EditorDocumentState | null;
  local: { path: string; entries: Array<{ name: string; is_dir?: boolean }> };
  remote: { path: string; entries: Array<{ name: string; is_dir?: boolean }> };
}

export interface EditorViewInstance {
  readOnly?: boolean;
  destroy(): void;
  focus(): void;
  getValue(): string;
  setValue(text: string): void;
  openSearch?(): void;
  goToLine?(line?: number): void;
}

export interface EditorBundleGlobal {
  mount(
    host: unknown,
    opts: {
      value: string;
      readOnly: boolean;
      languagePath: string;
      onDocChange: () => void;
      onCursorChange: (pos: { line?: number; column?: number } | null) => void;
    },
  ): EditorViewInstance;
}

export interface EditorModalDeps {
  $(id: string): EditorElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  languageTag?: string;
  state: EditorStateLike;
  activeTab(): { id?: number; is_local?: boolean } | null | undefined;
  tabId(): number;
  selectedNames(side: EditorPaneSide): string[];
  sideLabel(side: string): string;
  loadLocal(path: string): Promise<unknown>;
  loadRemote(path: string): Promise<unknown>;
  refreshPanes(side?: string | null): Promise<unknown>;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  win?: Window & { SSHBossEditor?: EditorBundleGlobal };
  doc?: Document;
  confirmDialog?: ConfirmDialog;
  promptDialog?: PromptDialog;
}

interface EditorFileInfo {
  size?: number;
  mtime?: number;
  mtime_ns?: string | number;
  etag?: string | null;
  checksum_sha256?: string | null;
  encoding?: string;
  eol?: string;
  bom?: boolean;
}

interface EditorReadResponse {
  success?: boolean;
  error?: unknown;
  content?: string;
  info?: EditorFileInfo;
}

interface EditorSaveResponse {
  success?: boolean;
  error?: unknown;
  exists?: boolean;
  conflict_etag?: string | null;
  conflict_checksum?: string | null;
  message?: string;
  info?: EditorFileInfo;
}

interface ExternalSessionItem {
  id: string;
  editor?: string;
  upload_count?: number;
  last_error?: string;
}

interface ExternalSessionsResponse {
  success?: boolean;
  error?: unknown;
  id?: string;
  editor?: string;
  uploaded?: boolean;
  sessions?: ExternalSessionItem[];
}

export const DEFAULT_TEXT_ENCODINGS = [
  'UTF-8', 'UTF-16LE', 'UTF-16BE', 'ISO-8859-1', 'Windows-1252',
  'Windows-1250', 'Windows-1251', 'Shift_JIS', 'EUC-JP', 'GBK', 'Big5', 'EUC-KR',
];

export function createEditorModalController(deps: EditorModalDeps) {
  const {
    $, t, state, activeTab, tabId, selectedNames, sideLabel,
    loadLocal, loadRemote, refreshPanes, openModal, closeModal,
    toast, errorMessage, apiGet, apiPost,
  } = deps;
  const toastError = makeToastError(toast, errorMessage);
  const getWin = (): Window & { SSHBossEditor?: EditorBundleGlobal } =>
    hostWindow<Window & { SSHBossEditor?: EditorBundleGlobal }>(deps.win);
  const getDoc = (): Document => hostDocument(deps.doc);
  const askConfirm = hostConfirm(deps.confirmDialog);
  const askPrompt = hostPrompt(deps.promptDialog);

  let externalEditorPollTimer: ReturnType<typeof setInterval> | null = null;
  let editorPollTimer: ReturnType<typeof setInterval> | null = null;
  let pendingEditorEncodingRetry: {
    path: string;
    side: EditorPaneSide;
    readOnly: boolean;
    initialLine?: number;
    restoreEncoding: string | null;
  } | null = null;
  let editorInstance: EditorViewInstance | null = null;

  function selectedFile(side: EditorPaneSide): { side: EditorPaneSide; name: string; path: string } | null {
    const names = selectedNames(side);
    const first = names[0];
    if (names.length !== 1 || !first) {
      toast(t("Select exactly one file in the {side} panel.", { side: sideLabel(side) }), true);
      return null;
    }
    const entry = state[side].entries.find(item => item.name === first);
    if (!entry || entry.is_dir) {
      toast(t("Select a file, not a directory."), true);
      return null;
    }
    return { side, name: first, path: joinPath(state[side].path, first) };
  }

  async function viewSelected(side?: EditorPaneSide): Promise<void> {
    const target = selectedFile(side || state.focusPane);
    if (!target) return;
    await openEditor(target.path, target.side, true);
  }

  async function editSelected(side?: EditorPaneSide): Promise<void> {
    const target = side || state.focusPane;
    const file = selectedFile(target);
    if (!file) return;
    await openEditor(file.path, target, false);
  }

  function selectEncoding(id: string, desired?: string | null): void {
    const select = $(id);
    if (!select) return;
    const options = Array.from(select.options);
    const wanted = String(desired || 'utf-8').toLowerCase();
    const option = options.find(item => item.value.toLowerCase() === wanted)
      || options.find(item => item.value.toLowerCase() === 'utf-8')
      || options[0];
    if (option) select.value = option.value;
  }

  function populateEncodingSelects(): void {
    const d = getDoc();
    const list = Array.isArray(state.supportedEncodings) && state.supportedEncodings.length
      ? state.supportedEncodings
      : DEFAULT_TEXT_ENCODINGS;
    for (const id of ['editorEncoding', 'searchEncoding', 'editorRetryEncoding']) {
      const sel = $(id);
      if (!sel) continue;
      const current = sel.value || 'UTF-8';
      sel.innerHTML = '';
      for (const enc of list) {
        const opt = d.createElement('option');
        opt.value = enc;
        opt.textContent = enc;
        sel.appendChild(opt);
      }
      selectEncoding(id, current);
    }
  }

  async function pollEditorFile(): Promise<void> {
    const modal = $('editorModal');
    if (!state.editor || state.editor.isNew || !modal || !modal.classList.contains('open')) return;
    const endpoint = state.editor.side === 'local' ? '/api/local/edit' : '/api/remote/edit';
    const data = await apiGet<EditorReadResponse>(
      endpoint + '?tab=' + tabId() + '&path=' + encodePath(state.editor.path) + '&stat=1',
    );
    if (!data || !data.success || !data.info || !state.editor) return;
    const currentMtime = data.info.mtime;
    const currentMtimeNs = data.info.mtime_ns;
    const baseMtime = state.editor.baseMtime;
    const baseMtimeNs = state.editor.baseMtimeNs;
    const tab = activeTab();
    const changed = (state.editor.side === 'local' || !!(tab && tab.is_local))
      ? String(currentMtimeNs) !== String(baseMtimeNs)
      : (state.editor.baseChecksum && data.info.checksum_sha256
        ? data.info.checksum_sha256 !== state.editor.baseChecksum
        : (state.editor.baseEtag ? data.info.etag !== state.editor.baseEtag : currentMtime !== baseMtime));
    if (!changed) return;
    if (state.editor.dirty) {
      const statusEl = $('editorStatus');
      if (statusEl) statusEl.textContent = t('The file changed while it was open in the editor; reload before saving.');
      return;
    }
    await reloadEditorFile();
  }

  function startEditorPolling(): void {
    if (editorPollTimer) clearInterval(editorPollTimer);
    editorPollTimer = setInterval(() => { void pollEditorFile(); }, 3000);
  }

  function stopEditorPolling(): void {
    if (editorPollTimer) { clearInterval(editorPollTimer); editorPollTimer = null; }
  }

  function updateExternalEditorControls(): void {
    const supported = !!state.externalEditorSupported;
    const activeId = state.editor && state.editor.externalId;
    const extBtn = $('editorExternalBtn');
    const syncBtn = $('editorExternalSyncBtn');
    const closeBtn = $('editorExternalCloseBtn');
    const statusEl = $('editorExternalStatus');
    if (extBtn) extBtn.hidden = !supported || !!(state.editor && state.editor.readOnly);
    if (syncBtn) syncBtn.hidden = !supported || !activeId;
    if (closeBtn) closeBtn.hidden = !supported || !activeId;
    if (!activeId && statusEl) statusEl.textContent = '';
  }

  async function pollExternalEditorSessions(): Promise<void> {
    if (!state.editor || !state.editor.externalId) return;
    const data = await apiGet<ExternalSessionsResponse>('/api/editor/external');
    if (!data || !data.success || !Array.isArray(data.sessions) || !state.editor) return;
    const current = data.sessions.find(item => item && item.id === state.editor?.externalId);
    if (!current) {
      state.editor.externalId = null;
      state.editor.externalUploadCount = 0;
      if (externalEditorPollTimer) { clearInterval(externalEditorPollTimer); externalEditorPollTimer = null; }
      updateExternalEditorControls();
      return;
    }
    const prevCount = state.editor.externalUploadCount || 0;
    const nextCount = current.upload_count || 0;
    state.editor.externalUploadCount = nextCount;
    const statusEl = $('editorExternalStatus');
    if (statusEl) {
      if (current.last_error) {
        statusEl.textContent = current.last_error;
      } else {
        statusEl.textContent = t('External ({editor}): {count} sync(s)', {
          editor: current.editor || 'editor',
          count: nextCount,
        });
      }
    }
    if (nextCount > prevCount) {
      if (state.editor.side === 'local') void loadLocal(state.local.path);
      else void loadRemote(state.remote.path);
      if (!state.editor.dirty) {
        await reloadEditorFile();
      }
    }
  }

  async function syncExternalEditorNow(): Promise<void> {
    if (!state.editor || !state.editor.externalId) return;
    const result = await apiPost<ExternalSessionsResponse>('/api/editor/external/sync', { id: state.editor.externalId });
    if (!result || !result.success) {
      toastError(result && result.error, t('Cannot sync external editor changes.'));
      return;
    }
    await pollExternalEditorSessions();
    if (result.uploaded) {
      if (state.editor && state.editor.side === 'local') void loadLocal(state.local.path);
      else void loadRemote(state.remote.path);
      if (state.editor && !state.editor.dirty) {
        await reloadEditorFile();
      }
      toast(t('Synced external editor changes.'));
    } else {
      toast(t('No new external editor changes to sync.'));
    }
  }

  async function openInExternalEditor(): Promise<void> {
    if (!state.editor || !state.editor.path) return;
    const result = await apiPost<ExternalSessionsResponse>('/api/editor/external', {
      tab: tabId(),
      side: state.editor.side || 'remote',
      path: state.editor.path,
    });
    if (!result || !result.success || !result.id || !state.editor) {
      toastError(result && result.error, t('Cannot launch the external editor.'));
      return;
    }
    state.editor.externalId = result.id;
    state.editor.externalUploadCount = 0;
    updateExternalEditorControls();
    const statusEl = $('editorExternalStatus');
    if (statusEl) {
      statusEl.textContent = t('External ({editor}): {count} sync(s)', {
        editor: result.editor || 'editor',
        count: 0,
      });
    }
    if (externalEditorPollTimer) clearInterval(externalEditorPollTimer);
    externalEditorPollTimer = setInterval(() => { void pollExternalEditorSessions(); }, 1500);
    toast(t('Opened {path} in {editor}.', { path: state.editor.path, editor: result.editor || 'editor' }));
  }

  async function closeExternalEditorSession(): Promise<void> {
    if (!state.editor || !state.editor.externalId) return;
    const editId = state.editor.externalId;
    let result = await apiPost<ExternalSessionsResponse>('/api/editor/external/close', { id: editId });
    if (result && result.success === false) {
      if (!askConfirm(t("Close without saving your changes?"))) return;
      result = await apiPost<ExternalSessionsResponse>('/api/editor/external/close', { id: editId, force: true });
    }
    if (state.editor) state.editor.externalId = null;
    if (externalEditorPollTimer) { clearInterval(externalEditorPollTimer); externalEditorPollTimer = null; }
    updateExternalEditorControls();
    await reloadEditorFile();
  }

  async function changeEditorEncoding(): Promise<void> {
    if (!state.editor || !state.editor.path) return;
    const chosen = $('editorEncoding')?.value || 'UTF-8';
    if (!state.editor.dirty && !state.editor.isNew) {
      await openEditor(state.editor.path, state.editor.side, state.editor.readOnly, chosen);
    } else {
      markDirty();
    }
  }

  async function openNewFileInEditor(path: string, side?: EditorPaneSide): Promise<void> {
    const resolvedSide: EditorPaneSide = side || 'remote';
    populateEncodingSelects();
    state.editor = {
      path,
      side: resolvedSide,
      readOnly: false,
      isNew: true,
      content: '',
      original: '',
      baseMtime: null,
      baseMtimeNs: null,
      initialEncoding: 'utf-8',
      initialEol: 'lf',
      initialBom: false,
      hasFormatMetadata: false,
      externalId: null,
      externalUploadCount: 0,
      dirty: true,
    };
    selectEncoding('editorEncoding', 'UTF-8');
    const eolEl = $('editorEol');
    const bomEl = $('editorBom');
    if (eolEl) { eolEl.value = 'lf'; eolEl.disabled = false; }
    if (bomEl) { bomEl.checked = false; bomEl.disabled = false; }
    updateExternalEditorControls();
    const titleEl = $('editorTitle');
    if (titleEl) titleEl.textContent = t("{mode} {path}", { mode: t('Editing'), path });
    mountEditor('', false, path);
    const reloadBtn = $('editorReloadBtn');
    const saveBtn = $('editorSaveBtn');
    const saveAsBtn = $('editorSaveAsBtn');
    const statusEl = $('editorStatus');
    if (reloadBtn) reloadBtn.style.display = 'none';
    if (saveBtn) saveBtn.style.display = '';
    if (saveAsBtn) saveAsBtn.style.display = '';
    if (statusEl) statusEl.textContent = t("New file - not saved");
    openModal('editorModal');
    setTimeout(() => { if (editorInstance) editorInstance.focus(); }, 50);
  }

  function cancelEditorEncodingRetry(): void {
    const retry = pendingEditorEncodingRetry;
    pendingEditorEncodingRetry = null;
    closeModal('editorEncodingRetryModal');
    if (state.editor && retry && retry.restoreEncoding) selectEncoding('editorEncoding', retry.restoreEncoding);
  }

  async function retryEditorEncoding(): Promise<void> {
    const retry = pendingEditorEncodingRetry;
    if (!retry) return;
    await openEditor(
      retry.path,
      retry.side,
      retry.readOnly,
      $('editorRetryEncoding')?.value,
      retry.initialLine,
    );
  }

  async function openEditor(
    path: string,
    side?: EditorPaneSide,
    readOnly?: boolean,
    requestedEncoding?: string,
    initialLine?: number,
  ): Promise<void> {
    const resolvedSide: EditorPaneSide = side || 'remote';
    const isReadOnly = !!readOnly;
    populateEncodingSelects();
    const endpoint = resolvedSide === 'local' ? '/api/local/edit' : '/api/remote/edit';
    const encQuery = requestedEncoding ? '&encoding=' + encodeURIComponent(requestedEncoding) : '';
    const data = await apiGet<EditorReadResponse>(
      endpoint + '?tab=' + tabId() + '&path=' + encodePath(path) + encQuery,
    );
    if (!data || !data.success) {
      const error = String((data && data.error) || '');
      if (/invalid byte sequence|not valid utf-8|binary file containing nul/i.test(error)) {
        const sameEditor = state.editor && state.editor.path === path && state.editor.side === resolvedSide;
        const restoreEncoding = pendingEditorEncodingRetry?.restoreEncoding || (state.editor
          ? (sameEditor && !state.editor.dirty ? state.editor.initialEncoding : ($('editorEncoding')?.value ?? null))
          : null);
        pendingEditorEncodingRetry = { path, side: resolvedSide, readOnly: isReadOnly, initialLine, restoreEncoding };
        const errEl = $('editorEncodingRetryError');
        if (errEl) errEl.textContent = error;
        selectEncoding('editorRetryEncoding', requestedEncoding || 'utf-8');
        openModal('editorEncodingRetryModal');
      } else {
        toastError(error, t("Cannot open the file."));
      }
      return;
    }
    if (pendingEditorEncodingRetry) {
      pendingEditorEncodingRetry = null;
      closeModal('editorEncodingRetryModal');
    }
    const info = data.info || {};
    const content = data.content ?? '';
    const detectedEncoding = info.encoding || requestedEncoding || 'UTF-8';
    const detectedEol = info.eol || 'lf';
    const detectedBom = !!info.bom;
    const sameOpenTarget = !!(state.editor && state.editor.path === path && state.editor.side === resolvedSide);
    const preservedExternalId = sameOpenTarget && state.editor ? (state.editor.externalId || null) : null;
    const preservedUploadCount = sameOpenTarget && state.editor ? (state.editor.externalUploadCount || 0) : 0;
    state.editor = {
      path,
      side: resolvedSide,
      readOnly: isReadOnly,
      isNew: false,
      content,
      original: content,
      baseMtime: info.mtime ?? null,
      baseMtimeNs: info.mtime_ns ?? null,
      baseEtag: info.etag || null,
      baseChecksum: info.checksum_sha256 || null,
      initialEncoding: detectedEncoding,
      initialEol: detectedEol,
      initialBom: detectedBom,
      hasFormatMetadata: !!(info.encoding || info.eol !== undefined || info.bom !== undefined) || !!requestedEncoding,
      externalId: preservedExternalId,
      externalUploadCount: preservedUploadCount,
      dirty: false,
    };
    selectEncoding('editorEncoding', detectedEncoding);
    const eolEl = $('editorEol');
    const bomEl = $('editorBom');
    if (eolEl) { eolEl.value = detectedEol; eolEl.disabled = isReadOnly; }
    if (bomEl) { bomEl.checked = detectedBom; bomEl.disabled = isReadOnly; }
    updateExternalEditorControls();
    const titleEl = $('editorTitle');
    if (titleEl) titleEl.textContent = t("{mode} {path}", { mode: isReadOnly ? t('Viewing') : t('Editing'), path });
    mountEditor(content, isReadOnly, path);
    const targetLine = (typeof initialLine === 'number' && Number.isFinite(initialLine) && initialLine >= 1)
      ? Math.floor(initialLine)
      : null;
    if (targetLine && editorInstance && typeof editorInstance.goToLine === 'function') {
      editorInstance.goToLine(targetLine);
    }
    const reloadBtn = $('editorReloadBtn');
    const saveBtn = $('editorSaveBtn');
    const saveAsBtn = $('editorSaveAsBtn');
    const statusEl = $('editorStatus');
    if (reloadBtn) reloadBtn.style.display = '';
    if (saveBtn) saveBtn.style.display = isReadOnly ? 'none' : '';
    if (saveAsBtn) saveAsBtn.style.display = isReadOnly ? 'none' : '';
    if (statusEl) {
      statusEl.textContent = t("{size} bytes, modified {date}{readonly}", {
        size: info.size ?? 0,
        date: new Date((info.mtime ?? 0) * 1000).toLocaleString(deps.languageTag),
        readonly: isReadOnly ? t(' · read-only') : '',
      });
    }
    openModal('editorModal');
    startEditorPolling();
    setTimeout(() => {
      if (!editorInstance) return;
      if (targetLine && typeof editorInstance.goToLine === 'function') editorInstance.goToLine(targetLine);
      else editorInstance.focus();
    }, 50);
  }

  /* The editing surface is a CodeMirror view that lives in ui/src/editor.ts;
   * the page keeps the dialog, the dirty flag and the save/conflict rules.
   * The view is rebuilt per file so the language, the read-only facet and
   * the undo history never leak between documents. */
  function updateEditorCursorStatus(pos: { line?: number; column?: number } | null): void {
    const el = $('editorCursorPos');
    if (!el) return;
    if (!pos || typeof pos.line !== 'number' || typeof pos.column !== 'number') {
      el.textContent = '';
      return;
    }
    el.textContent = t('Ln {line}, Col {column}', { line: pos.line, column: pos.column });
  }

  function mountEditor(value: string, readOnly: boolean, path: string): void {
    const host = $('editorHost');
    if (editorInstance) { editorInstance.destroy(); editorInstance = null; }
    if (!host) return;
    host.innerHTML = '';
    updateEditorCursorStatus(null);
    const w = getWin();
    if (!w.SSHBossEditor || typeof w.SSHBossEditor.mount !== 'function') {
      // A page served without the build has no editor bundle; say so instead
      // of leaving an empty box.
      host.textContent = t('The editor failed to load.');
      return;
    }
    editorInstance = w.SSHBossEditor.mount(host, {
      value,
      readOnly: !!readOnly,
      languagePath: path,
      onDocChange: () => markDirty(),
      onCursorChange: pos => updateEditorCursorStatus(pos),
    });
  }

  function getEditorValue(): string {
    return editorInstance ? editorInstance.getValue() : '';
  }

  function setEditorValue(text: string): void {
    if (editorInstance) editorInstance.setValue(text);
  }

  function isEditorReadOnly(): boolean {
    return !!(editorInstance && editorInstance.readOnly);
  }

  function openEditorFind(): void {
    if (editorInstance && typeof editorInstance.openSearch === 'function') {
      editorInstance.openSearch();
    }
  }

  function openEditorGotoLine(explicitLine?: number): void {
    if (!editorInstance || typeof editorInstance.goToLine !== 'function') return;
    if (typeof explicitLine === 'number' && Number.isFinite(explicitLine) && explicitLine >= 1) {
      editorInstance.goToLine(explicitLine);
    } else {
      editorInstance.goToLine();
    }
  }

  function editorFormatChanged(): boolean {
    if (!state.editor) return false;
    const { encoding, eol, bom } = editorFormat();
    return encoding.toLowerCase() !== (state.editor.initialEncoding || 'UTF-8').toLowerCase()
      || eol !== (state.editor.initialEol || 'lf')
      || bom !== !!state.editor.initialBom;
  }

  function markDirty(): void {
    if (!state.editor || state.editor.readOnly) return;
    state.editor.dirty = state.editor.isNew || getEditorValue() !== state.editor.original || editorFormatChanged();
    const statusEl = $('editorStatus');
    if (statusEl) {
      statusEl.textContent = state.editor.dirty
        ? t("Modified - not saved")
        : t("No changes");
    }
  }

  const editorFormatChangeDocument = getDoc();
  const onEditorFormatChange = (event: Event): void => {
    const target = event.target;
    if (target === $('editorEol') || target === $('editorBom')) markDirty();
  };
  editorFormatChangeDocument.addEventListener('change', onEditorFormatChange);
  let editorFormatChangeBound = true;
  function disposeEditorFormatChangeListener(): void {
    if (!editorFormatChangeBound) return;
    editorFormatChangeBound = false;
    editorFormatChangeDocument.removeEventListener('change', onEditorFormatChange);
  }

  async function reloadEditorFile(): Promise<void> {
    if (!state.editor) return;
    if (state.editor.dirty && !askConfirm(t("Discard your changes and reload?"))) return;
    const chosen = $('editorEncoding')?.value || undefined;
    await openEditor(
      state.editor.path,
      state.editor.side,
      state.editor.readOnly,
      chosen !== 'UTF-8' ? chosen : undefined,
    );
  }

  /** The encoding, line ends and byte order mark chosen for the next save. */
  function editorFormat(): { encoding: string; eol: string; bom: boolean } {
    return {
      encoding: $('editorEncoding')?.value || 'UTF-8',
      eol: $('editorEol')?.value || 'lf',
      bom: !!$('editorBom')?.checked,
    };
  }

  /** Saves, asking before an existing item is replaced. Null when nothing was saved. */
  async function postEditorSave(
    endpoint: string,
    payload: Record<string, unknown>,
    localFile: boolean,
  ): Promise<EditorSaveResponse | null> {
    let result = await apiPost<EditorSaveResponse>(endpoint, payload);
    if (result && result.exists) {
      if (!askConfirm(t("An item named {name} already exists here. Replace it?", { name: payload.path }))) return null;
      delete payload.create_only;
      if (!localFile) {
        payload.base_etag = result.conflict_etag;
        if (result.conflict_checksum) payload.base_checksum = result.conflict_checksum;
      }
      result = await apiPost<EditorSaveResponse>(endpoint, payload);
    }
    if (result.success) return result;
    toastError(result.error, t("Cannot save."));
    return null;
  }

  /** The saved text and format become what later edits are compared with. */
  function noteEditorSaved(editor: NonNullable<typeof state.editor>, content: string): void {
    const format = editorFormat();
    editor.isNew = false;
    editor.content = content;
    editor.original = content;
    editor.initialEncoding = format.encoding;
    editor.initialEol = format.eol;
    editor.initialBom = format.bom;
    editor.dirty = false;
    const reloadBtn = $('editorReloadBtn');
    if (reloadBtn) reloadBtn.style.display = '';
  }

  async function saveEditorFile(): Promise<void> {
    if (!state.editor || state.editor.readOnly) return;
    const content = getEditorValue();
    const tab = activeTab();
    const local = state.editor.side === 'local';
    // The right pane of a local-to-local tab is a local directory too, but
    // it uses the remote endpoint because that is the pane's route. Its
    // save still needs the nanosecond timestamp the local writer compares.
    const localFile = local || !!(tab && tab.is_local);
    const payload: Record<string, unknown> = {
      tab: tabId(),
      path: state.editor.path,
      content,
    };
    if (state.editor.hasFormatMetadata || editorFormatChanged()) {
      Object.assign(payload, editorFormat());
    }
    if (state.editor.isNew) {
      payload.create_only = true;
    } else if (localFile) {
      payload.base_mtime_ns = state.editor.baseMtimeNs;
    } else {
      payload.base_etag = state.editor.baseEtag;
      if (state.editor.baseChecksum) payload.base_checksum = state.editor.baseChecksum;
    }
    const saveEndpoint = local ? '/api/local/save' : '/api/remote/save';
    const result = await postEditorSave(saveEndpoint, payload, localFile);
    if (!result || !state.editor) return;
    noteEditorSaved(state.editor, content);
    if (result.info) {
      state.editor.baseMtime = result.info.mtime ?? null;
      state.editor.baseMtimeNs = result.info.mtime_ns ?? null;
    }
    if (!localFile) {
      state.editor.baseEtag = null;
      state.editor.baseChecksum = null;
    }
    toast(result.message || t("Saved {path}", { path: state.editor.path }));
    const statusEl = $('editorStatus');
    if (statusEl) statusEl.textContent = result.message || t("Saved.");
    await refreshPanes(local ? 'local' : 'remote');
  }

  async function saveEditorFileAs(): Promise<void> {
    if (!state.editor || state.editor.readOnly) return;
    const tab = activeTab();
    const side: EditorPaneSide = state.editor.side === 'local' ? 'local' : 'remote';
    const usesLocalPaths = side === 'local' || !!(tab && tab.is_local) || isSafPath(state.editor.path);
    const promptLabel = side === 'local' ? t("Save as (local path):") : t("Save as (remote path):");
    const entered = askPrompt(promptLabel, state.editor.path);
    if (!entered || !entered.trim()) return;
    const rawTarget = entered.trim();
    const resolvedTarget = (!isSafPath(rawTarget) && !rawTarget.includes('/') && !rawTarget.includes('\\'))
      ? joinPath(usesLocalPaths ? localParentPath(state.editor.path) : parentPath(state.editor.path), rawTarget)
      : rawTarget;
    const content = getEditorValue();
    const saveAsPayload: Record<string, unknown> = {
      tab: tabId(),
      path: resolvedTarget,
      content,
      create_only: true,
    };
    if (state.editor.hasFormatMetadata || editorFormatChanged()) {
      Object.assign(saveAsPayload, editorFormat());
    }
    const saveEndpoint = side === 'local' ? '/api/local/save' : '/api/remote/save';
    const result = await postEditorSave(saveEndpoint, saveAsPayload, usesLocalPaths);
    if (!result || !state.editor) return;
    state.editor.path = resolvedTarget;
    noteEditorSaved(state.editor, content);
    state.editor.baseMtime = result.info ? (result.info.mtime ?? null) : null;
    state.editor.baseMtimeNs = result.info ? (result.info.mtime_ns ?? null) : null;
    state.editor.baseEtag = null;
    state.editor.baseChecksum = null;
    // Rebuild the view so the language and the read-only facet follow the new
    // name instead of the one the file had when it was opened.
    mountEditor(content, state.editor.readOnly, resolvedTarget);
    const titleEl = $('editorTitle');
    const statusEl = $('editorStatus');
    if (titleEl) titleEl.textContent = t("Editing {path}", { path: resolvedTarget });
    if (statusEl) statusEl.textContent = result.message || t("Saved.");
    toast(result.message || t("Saved as {path}", { path: resolvedTarget }));
    await refreshPanes(side);
  }

  async function closeEditor(): Promise<void> {
    if (state.editor && state.editor.dirty && !askConfirm(t("Close without saving your changes?"))) return;
    if (state.editor && state.editor.externalId) {
      const result = await apiPost<ExternalSessionsResponse>('/api/editor/external/close', { id: state.editor.externalId });
      if (!result || !result.success) {
        toastError(result && result.error, t('Cannot sync external editor changes.'));
        return;
      }
      state.editor.externalId = null;
    }
    stopEditorPolling();
    if (externalEditorPollTimer) { clearInterval(externalEditorPollTimer); externalEditorPollTimer = null; }
    closeModal('editorModal');
    if (editorInstance) { editorInstance.destroy(); editorInstance = null; }
  }

  return {
    selectedFile,
    viewSelected,
    editSelected,
    selectEncoding,
    populateEncodingSelects,
    pollEditorFile,
    startEditorPolling,
    stopEditorPolling,
    updateExternalEditorControls,
    pollExternalEditorSessions,
    syncExternalEditorNow,
    openInExternalEditor,
    closeExternalEditorSession,
    changeEditorEncoding,
    openNewFileInEditor,
    cancelEditorEncodingRetry,
    retryEditorEncoding,
    openEditor,
    updateEditorCursorStatus,
    mountEditor,
    getEditorValue,
    setEditorValue,
    isEditorReadOnly,
    openEditorFind,
    openEditorGotoLine,
    editorFormatChanged,
    markDirty,
    disposeEditorFormatChangeListener,
    reloadEditorFile,
    saveEditorFile,
    saveEditorFileAs,
    closeEditor,
  };
}

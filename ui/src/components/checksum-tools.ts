/**
 * File checksum calculation, GNU manifest verification, clipboard copy, and
 * manifest file export controller.
 *
 * Extracted from inline `<script>` in `source/gui/web/index.html` into the
 * typed TypeScript bundle (`SSHBossCore`).
 */

export type ChecksumPaneSide = 'local' | 'remote';

export interface ChecksumElementLike {
  value: string;
  textContent: string | null;
  innerHTML: string;
  appendChild(child: Node): Node;
}

export interface ChecksumPaneEntryLike {
  name: string;
  is_dir?: boolean;
}

export interface ChecksumStateLike {
  focusPane: ChecksumPaneSide;
  local: {
    path: string;
    entries: ChecksumPaneEntryLike[];
  };
  remote: {
    path: string;
    entries: ChecksumPaneEntryLike[];
  };
}

export interface ChecksumTabLike {
  id: number;
  connected?: boolean;
}

export interface ChecksumItemResult {
  name: string;
  checksum?: string;
  error?: string;
}

export interface ChecksumToolsDeps {
  $(id: string): ChecksumElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  sideLabel(side: ChecksumPaneSide): string;
  state: ChecksumStateLike;
  activeTab(): ChecksumTabLike | null | undefined;
  selectedNames(side: ChecksumPaneSide): string[];
  openModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  joinPath(base: string, leaf: string, isRemote?: boolean): string;
  propertyTable(rows: Array<[string, Node | string]>): Node;
  refreshPanes(side?: ChecksumPaneSide): Promise<unknown>;
  apiPost<T = Record<string, unknown>>(
    path: string,
    body?: Record<string, unknown>,
  ): Promise<T>;
  doc?: Document;
  promptDialog?: (message: string, defaultValue?: string) => string | null;
  clipboard?: { writeText(text: string): Promise<void> } | null;
}

interface ChecksumModalState {
  side: ChecksumPaneSide;
  dirPath: string;
  names: string[];
  algorithm: string;
  results: ChecksumItemResult[];
  manifest?: string;
  defaultFilename?: string;
}

interface ChecksumComputeResponse {
  success?: boolean;
  error?: unknown;
  algorithm?: string;
  results?: ChecksumItemResult[];
  manifest?: string;
  default_filename?: string;
}

interface ChecksumManifestResponse {
  manifest?: string;
  default_filename?: string;
}

interface ChecksumVerifyItem {
  name: string;
  status: 'matched' | 'mismatched' | string;
}

interface ChecksumVerifyResponse {
  valid_input?: boolean;
  items?: ChecksumVerifyItem[];
  compared?: number;
  matched?: number;
  mismatched?: number;
}

interface SaveManifestResponse {
  success?: boolean;
  error?: unknown;
}

export interface ChecksumToolsController {
  resolveChecksumManifest(): Promise<{ manifest: string; defaultFilename: string }>;
  renderChecksumModalBody(): void;
  recalculateChecksumModal(): Promise<void>;
  verifyChecksumsInModal(): Promise<void>;
  copyChecksumManifest(): Promise<void>;
  saveChecksumManifestFile(): Promise<void>;
  openChecksum(explicitAlgorithm?: string): Promise<void>;
}

export function createChecksumToolsController(deps: ChecksumToolsDeps): ChecksumToolsController {
  const {
    $,
    t,
    sideLabel,
    state,
    activeTab,
    selectedNames,
    openModal,
    toast,
    errorMessage,
    joinPath,
    propertyTable,
    refreshPanes,
    apiPost,
  } = deps;
  const doc = (): Document => deps.doc ?? document;
  const promptUser = (message: string, defaultValue?: string): string | null => {
    if (deps.promptDialog) {
      return deps.promptDialog(message, defaultValue);
    }
    return typeof prompt === 'function' ? prompt(message, defaultValue) : null;
  };
  const getClipboard = (): { writeText(text: string): Promise<void> } | null => {
    if (deps.clipboard !== undefined) {
      return deps.clipboard;
    }
    return typeof navigator !== 'undefined' && navigator.clipboard ? navigator.clipboard : null;
  };

  let checksumModalState: ChecksumModalState | null = null;

  async function resolveChecksumManifest(): Promise<{
    manifest: string;
    defaultFilename: string;
  }> {
    if (!checksumModalState) {
      return { manifest: '', defaultFilename: 'SHA256SUMS' };
    }
    if (typeof checksumModalState.manifest === 'string' && checksumModalState.defaultFilename) {
      return {
        manifest: checksumModalState.manifest,
        defaultFilename: checksumModalState.defaultFilename,
      };
    }
    const built = await apiPost<ChecksumManifestResponse>('/api/checksum/manifest', {
      algorithm: checksumModalState.algorithm || 'sha-256',
      names: checksumModalState.names || [],
      results: checksumModalState.results || [],
    });
    const manifest = built && typeof built.manifest === 'string' ? built.manifest : '';
    const defaultFilename = (built && built.default_filename) || 'SHA256SUMS';
    checksumModalState.manifest = manifest;
    checksumModalState.defaultFilename = defaultFilename;
    return { manifest, defaultFilename };
  }

  function renderChecksumModalBody(): void {
    if (!checksumModalState) {
      return;
    }
    const { algorithm, results } = checksumModalState;
    const titleEl = $('propertiesTitle');
    if (titleEl) {
      titleEl.textContent = t('Checksums ({algorithm})', { algorithm });
    }
    const body = $('propertiesBody');
    if (!body) {
      return;
    }
    body.innerHTML = '';

    const d = doc();
    const controls = d.createElement('div');
    controls.className = 'form-row';
    controls.style.marginBottom = '8px';
    controls.style.flexWrap = 'wrap';
    controls.style.gap = '6px';
    const algSelect = d.createElement('select');
    algSelect.id = 'checksumAlgorithmSelect';
    algSelect.className = 'select-field';
    algSelect.style.width = 'auto';
    for (const alg of ['sha-256', 'sha-1', 'md5', 'crc32']) {
      const opt = d.createElement('option');
      opt.value = alg;
      opt.textContent = alg.toUpperCase();
      if (String(algorithm || '').toLowerCase() === alg) {
        opt.selected = true;
      }
      algSelect.appendChild(opt);
    }
    const recalcBtn = d.createElement('button');
    recalcBtn.type = 'button';
    recalcBtn.id = 'checksumRecalcBtn';
    recalcBtn.className = 'btn';
    recalcBtn.textContent = t('Recalculate');
    recalcBtn.onclick = () => {
      void recalculateChecksumModal();
    };

    const copyBtn = d.createElement('button');
    copyBtn.type = 'button';
    copyBtn.id = 'checksumCopyAllBtn';
    copyBtn.className = 'btn';
    copyBtn.textContent = t('Copy manifest');
    copyBtn.onclick = () => {
      void copyChecksumManifest();
    };

    const saveBtn = d.createElement('button');
    saveBtn.type = 'button';
    saveBtn.id = 'checksumSaveFileBtn';
    saveBtn.className = 'btn';
    saveBtn.textContent = t('Save checksum file');
    saveBtn.onclick = () => {
      void saveChecksumManifestFile();
    };

    controls.appendChild(algSelect);
    controls.appendChild(recalcBtn);
    controls.appendChild(copyBtn);
    controls.appendChild(saveBtn);
    body.appendChild(controls);

    for (const item of results || []) {
      const valWrap = d.createElement('div');
      valWrap.style.display = 'flex';
      valWrap.style.alignItems = 'center';
      valWrap.style.gap = '6px';
      valWrap.style.flexWrap = 'wrap';
      const code = d.createElement('span');
      code.textContent = item.checksum || item.error || '';
      valWrap.appendChild(code);
      const badge = d.createElement('span');
      badge.className = 'checksum-verify-badge hint';
      badge.dataset.file = item.name || '';
      valWrap.appendChild(badge);
      body.appendChild(propertyTable([[item.name, valWrap]]));
    }

    const verifyRow = d.createElement('div');
    verifyRow.className = 'form-row stack-top';
    verifyRow.style.gap = '6px';
    const verifyInput = d.createElement('textarea');
    verifyInput.id = 'checksumVerifyInput';
    verifyInput.className = 'input-field';
    verifyInput.rows = 2;
    verifyInput.style.flex = '1';
    verifyInput.placeholder = t('Paste expected checksum or sha256sum line(s) to verify…');
    const verifyBtn = d.createElement('button');
    verifyBtn.type = 'button';
    verifyBtn.id = 'checksumVerifyBtn';
    verifyBtn.className = 'btn btn-primary';
    verifyBtn.textContent = t('Verify');
    verifyBtn.onclick = () => {
      void verifyChecksumsInModal();
    };
    verifyRow.appendChild(verifyInput);
    verifyRow.appendChild(verifyBtn);
    body.appendChild(verifyRow);

    const verifyStatus = d.createElement('div');
    verifyStatus.id = 'checksumVerifyStatus';
    verifyStatus.className = 'hint';
    body.appendChild(verifyStatus);
  }

  async function recalculateChecksumModal(): Promise<void> {
    if (!checksumModalState) {
      return;
    }
    const algSelect = $('checksumAlgorithmSelect');
    const alg = ((algSelect && algSelect.value) || 'sha-256').trim();
    const tab = activeTab();
    if (checksumModalState.side === 'remote' && (!tab || !tab.connected)) {
      toast(t('Not connected.'), true);
      return;
    }
    const result =
      checksumModalState.side === 'local'
        ? await apiPost<ChecksumComputeResponse>('/api/local/checksum', {
            tab: tab ? tab.id : 0,
            local_dir: checksumModalState.dirPath,
            algorithm: alg,
            names: checksumModalState.names,
          })
        : await apiPost<ChecksumComputeResponse>('/api/remote/checksum', {
            tab: tab!.id,
            algorithm: alg,
            names: checksumModalState.names,
          });
    if (!result || !result.success) {
      toast(errorMessage(result && result.error, t('Cannot read the checksum.')), true);
      return;
    }
    checksumModalState.algorithm = result.algorithm || alg;
    checksumModalState.results = result.results || [];
    checksumModalState.manifest = typeof result.manifest === 'string' ? result.manifest : undefined;
    checksumModalState.defaultFilename = result.default_filename || undefined;
    renderChecksumModalBody();
  }

  async function verifyChecksumsInModal(): Promise<void> {
    if (!checksumModalState) {
      return;
    }
    const verifyInput = $('checksumVerifyInput');
    const raw = (verifyInput && verifyInput.value) || '';
    const statusEl = $('checksumVerifyStatus');
    const report = await apiPost<ChecksumVerifyResponse>('/api/checksum/verify', {
      expected: raw,
      results: checksumModalState.results || [],
    });
    if (!report || !report.valid_input) {
      if (statusEl) {
        statusEl.textContent = t('Enter a valid hex digest or checksum manifest line.');
      }
      return;
    }
    const badges = Array.from(
      doc().querySelectorAll<HTMLElement>('#propertiesBody .checksum-verify-badge'),
    );
    for (const item of report.items || []) {
      const badge = badges.find((el) => el.dataset && el.dataset.file === item.name);
      if (!badge) {
        continue;
      }
      if (item.status === 'matched') {
        badge.textContent = `✓ ${t('Matched')}`;
      } else if (item.status === 'mismatched') {
        badge.textContent = `✗ ${t('Mismatch')}`;
      } else {
        badge.textContent = '';
      }
    }
    const compared = report.compared || 0;
    const matched = report.matched || 0;
    const mismatched = report.mismatched || 0;
    if (!compared) {
      if (statusEl) {
        statusEl.textContent = t('No matching filenames found in the pasted checksum text.');
      }
      return;
    }
    if (mismatched === 0) {
      if (statusEl) {
        statusEl.textContent = t('Checksum verified: {matched}/{total} matched.', {
          matched,
          total: compared,
        });
      }
    } else if (statusEl) {
      statusEl.textContent = t(
        'Checksum mismatch: {mismatched} failed ({matched}/{total} matched).',
        { mismatched, matched, total: compared },
      );
    }
  }

  async function copyChecksumManifest(): Promise<void> {
    if (!checksumModalState) {
      return;
    }
    const { manifest } = await resolveChecksumManifest();
    if (!manifest) {
      return;
    }
    try {
      const clip = getClipboard();
      if (clip && typeof clip.writeText === 'function') {
        await clip.writeText(manifest.trimEnd());
        toast(t('Copied checksums to the clipboard.'));
        return;
      }
    } catch {
      // Fall back to Verify textarea below.
    }
    const verifyInput = $('checksumVerifyInput');
    if (verifyInput) {
      verifyInput.value = manifest.trimEnd();
      toast(t('Placed checksum manifest in the text box.'));
    }
  }

  async function saveChecksumManifestFile(): Promise<void> {
    if (!checksumModalState) {
      return;
    }
    const { manifest, defaultFilename } = await resolveChecksumManifest();
    if (!manifest) {
      return;
    }
    const chosen = promptUser(t('Save checksum file as:'), defaultFilename);
    if (!chosen || !chosen.trim()) {
      return;
    }
    const leaf = chosen.trim();
    if (leaf.includes('/') || leaf.includes('\\') || leaf === '.' || leaf === '..') {
      toast(t('Enter a single file name without path separators.'), true);
      return;
    }
    const tab = activeTab();
    if (checksumModalState.side === 'remote' && (!tab || !tab.connected)) {
      toast(t('Not connected.'), true);
      return;
    }
    const targetPath = joinPath(
      checksumModalState.dirPath,
      leaf,
      checksumModalState.side === 'remote',
    );
    const endpoint =
      checksumModalState.side === 'local' ? '/api/local/save' : '/api/remote/save';
    const payload =
      checksumModalState.side === 'local'
        ? {
            tab: tab ? tab.id : 0,
            path: targetPath,
            content: manifest,
            encoding: 'UTF-8',
            eol: 'lf',
            create_only: true,
          }
        : {
            tab: tab!.id,
            path: targetPath,
            content: manifest,
            encoding: 'UTF-8',
            eol: 'lf',
            create_only: true,
          };
    const res = await apiPost<SaveManifestResponse>(endpoint, payload);
    if (!res || !res.success) {
      toast(errorMessage(res && res.error, t('Cannot save the checksum file.')), true);
      return;
    }
    toast(t('Saved checksum file "{name}".', { name: leaf }));
    await refreshPanes(checksumModalState.side);
  }

  async function openChecksum(explicitAlgorithm?: string): Promise<void> {
    const side = state.focusPane;
    const tab = activeTab();
    if (side === 'remote' && (!tab || !tab.connected)) {
      toast(t('Not connected.'), true);
      return;
    }
    const paneEntries = state[side] ? state[side].entries : [];
    const names = selectedNames(side).filter((name) => {
      const entry = paneEntries.find((item) => item.name === name);
      return Boolean(entry && !entry.is_dir);
    });
    if (!names.length) {
      toast(t('Select one or more files in the {side} panel first.', { side: sideLabel(side) }), true);
      return;
    }
    const algorithm =
      typeof explicitAlgorithm === 'string' && explicitAlgorithm.trim()
        ? explicitAlgorithm.trim()
        : promptUser(t('Algorithm (sha-256, sha-1, md5 or crc32):'), 'sha-256');
    if (!algorithm) {
      return;
    }
    const dirPath = state[side].path;
    const result =
      side === 'local'
        ? await apiPost<ChecksumComputeResponse>('/api/local/checksum', {
            tab: tab ? tab.id : 0,
            local_dir: dirPath,
            algorithm: algorithm.trim(),
            names,
          })
        : await apiPost<ChecksumComputeResponse>('/api/remote/checksum', {
            tab: tab!.id,
            algorithm: algorithm.trim(),
            names,
          });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot read the checksum.')), true);
      return;
    }
    checksumModalState = {
      side,
      dirPath,
      names: names.slice(),
      algorithm: result.algorithm || algorithm.trim(),
      results: result.results || [],
      manifest: typeof result.manifest === 'string' ? result.manifest : undefined,
      defaultFilename: result.default_filename || undefined,
    };
    renderChecksumModalBody();
    openModal('propertiesModal');
  }

  return {
    resolveChecksumManifest,
    renderChecksumModalBody,
    recalculateChecksumModal,
    verifyChecksumsInModal,
    copyChecksumManifest,
    saveChecksumManifestFile,
    openChecksum,
  };
}

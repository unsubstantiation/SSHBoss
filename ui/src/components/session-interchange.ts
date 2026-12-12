/**
 * Session URL generation/parsing, native launch URL intake, cached SSH host keys
 * manager, and multi-format session importer controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface SessionTabSummary {
  id: number;
  is_local?: boolean;
  connected?: boolean;
}

export interface HostKeyEntry {
  host: string;
  port: number;
  host_port?: string;
  key_type: string;
  fingerprint: string;
  pin?: string;
}

export interface ImportSiteEntry {
  name: string;
  protocol?: string;
  username?: string;
  host?: string;
  port?: number;
  remote_dir?: string;
  local_dir?: string;
  has_external_key?: boolean;
  has_external_jump_key?: boolean;
  needs_jump_hostkeys?: boolean;
}

export interface ImportSourceRecord {
  exists?: boolean;
  error?: string;
  path?: string;
  fingerprint?: string;
  entries?: ImportSiteEntry[];
  skipped?: Array<{ name: string; reason: string }>;
}

export interface SessionInterchangeElementLike {
  value: string;
  checked: boolean;
  textContent: string | null;
  innerHTML: string;
  options?: ArrayLike<{ value: string; disabled: boolean }>;
  files?: ArrayLike<File> | null;
  focus(): void;
  select?(): void;
  click(): void;
  replaceChildren(...nodes: Node[]): void;
  appendChild(child: Node): Node;
}

export interface SessionInterchangeDeps {
  $(id: string): SessionInterchangeElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  tn(singular: string, plural: string, count: number, params?: Record<string, unknown>): string;
  state: { selectedSite: unknown };
  activeTab(): SessionTabSummary | null | undefined;
  hostCaps(): { nativeIpc?: boolean } | null | undefined;
  nativeInvokeLaunchUrl?(): Promise<unknown>;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  openSiteManager(): Promise<unknown>;
  fillSiteForm(session: Record<string, unknown>): void;
  connectFromSiteManager(saveFirst?: boolean): Promise<unknown>;
  loadSessions(): Promise<unknown>;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  promptDialog?: (message: string, defaultValue?: string) => string | null;
  confirmDialog?: (message: string) => boolean;
  clipboard?: { writeText(text: string): Promise<void> } | null;
}

interface SessionUrlApiResponse {
  success?: boolean;
  error?: unknown;
  url?: string;
  open_command?: string;
  script_snippet?: string;
  openssh_command?: string;
  include_password?: boolean;
  has_password?: boolean;
  session?: Record<string, unknown>;
}

interface HostKeysApiResponse {
  success?: boolean;
  error?: unknown;
  entries?: HostKeyEntry[];
  imported?: number;
  skipped?: number;
}

interface SessionImportApiResponse {
  success?: boolean;
  error?: unknown;
  sources?: ImportSourceRecord[];
  imported?: string[];
  omitted_keys?: string[];
  skipped?: Array<{ name: string; reason: string }>;
}

export function createSessionInterchangeController(deps: SessionInterchangeDeps) {
  const {
    $,
    t,
    tn,
    state,
    activeTab,
    hostCaps,
    openModal,
    closeModal,
    toast,
    errorMessage,
    openSiteManager,
    fillSiteForm,
    connectFromSiteManager,
    loadSessions,
    apiGet,
    apiPost,
  } = deps;

  const doc = deps.doc ?? document;
  const promptUser =
    deps.promptDialog ?? ((msg: string, def?: string) => (def !== undefined ? prompt(msg, def) : prompt(msg)));
  const confirmUser = deps.confirmDialog ?? ((msg: string) => confirm(msg));
  const getClipboard = () =>
    deps.clipboard !== undefined
      ? deps.clipboard
      : typeof navigator !== 'undefined' && navigator.clipboard
        ? navigator.clipboard
        : null;

  let lastSessionUrlData: SessionUrlApiResponse | null = null;
  let takingLaunchUrl = false;
  let deferredLaunchUrl: string | null = null;
  let cachedHostKeysAll: HostKeyEntry[] = [];

  let importScan: {
    source: string;
    path: string;
    fileName?: string;
    content?: string;
    fingerprint: string;
  } | null = null;
  let importScanRequest = 0;
  let importPickedFile: { name: string; content: string } | null = null;

  async function openSessionUrl(): Promise<void> {
    const tab = activeTab();
    if (!tab || tab.is_local) {
      toast(t('A local tab has no session URL.'), true);
      return;
    }
    lastSessionUrlData = null;
    const fmtEl = $('sessionUrlFormat');
    if (fmtEl) fmtEl.value = 'url';
    const pwEl = $('urlIncludePassword');
    const txtEl = $('sessionUrlText');
    const statusEl = $('sessionUrlStatus');
    const pasteEl = $('pasteSessionUrlInput');
    if (pwEl) pwEl.checked = false;
    if (txtEl) txtEl.value = '';
    if (statusEl) statusEl.textContent = '';
    if (pasteEl) pasteEl.value = '';
    openModal('sessionUrlModal');
    await loadSessionUrl();
  }

  function openPasteSessionUrl(): void {
    const pwEl = $('urlIncludePassword');
    const txtEl = $('sessionUrlText');
    const statusEl = $('sessionUrlStatus');
    const pasteEl = $('pasteSessionUrlInput');
    if (pwEl) pwEl.checked = false;
    if (txtEl) txtEl.value = '';
    if (statusEl) {
      statusEl.textContent = t(
        'Paste a session URL below to inspect it in Site Manager or connect immediately.',
      );
    }
    if (pasteEl) pasteEl.value = '';
    openModal('sessionUrlModal');
    const tab = activeTab();
    if (tab && !tab.is_local && tab.connected) {
      void loadSessionUrl();
    }
    setTimeout(() => {
      const target = $('pasteSessionUrlInput');
      if (target) target.focus();
    }, 30);
  }

  async function checkNativeLaunchUrl(): Promise<void> {
    const caps = hostCaps();
    if (!caps || !caps.nativeIpc || takingLaunchUrl || doc.querySelector('.modal-overlay.open')) {
      return;
    }
    if (!deps.nativeInvokeLaunchUrl) return;
    takingLaunchUrl = true;
    try {
      const url = deferredLaunchUrl || (await deps.nativeInvokeLaunchUrl());
      if (typeof url === 'string' && url) {
        if (doc.querySelector('.modal-overlay.open')) {
          deferredLaunchUrl = url;
          return;
        }
        deferredLaunchUrl = null;
        openPasteSessionUrl();
        const pasteEl = $('pasteSessionUrlInput');
        if (pasteEl) pasteEl.value = url;
      }
    } catch (_) {
      // Older native hosts have no launch URL command.
    } finally {
      takingLaunchUrl = false;
    }
  }

  async function parseEnteredSessionUrl(
    rawUrl: unknown,
  ): Promise<Record<string, unknown> | null> {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) {
      toast(t('Enter a session URL.'), true);
      return null;
    }
    const res = await apiPost<SessionUrlApiResponse>('/api/session/url', { url: trimmed });
    if (!res || !res.success || !res.session) {
      toast(errorMessage(res && res.error, t('Invalid session URL.')), true);
      return null;
    }
    return res.session;
  }

  async function loadPastedUrlIntoSiteManager(): Promise<void> {
    const pasteEl = $('pasteSessionUrlInput');
    const raw = pasteEl ? pasteEl.value : '';
    const session = await parseEnteredSessionUrl(raw);
    if (!session) return;
    closeModal('sessionUrlModal');
    await openSiteManager();
    state.selectedSite = null;
    fillSiteForm(session);
  }

  async function connectPastedSessionUrl(): Promise<void> {
    const pasteEl = $('pasteSessionUrlInput');
    const raw = pasteEl ? pasteEl.value : '';
    const session = await parseEnteredSessionUrl(raw);
    if (!session) return;
    closeModal('sessionUrlModal');
    await openSiteManager();
    state.selectedSite = null;
    fillSiteForm(session);
    await connectFromSiteManager(false);
  }

  async function promptPasteUrlIntoSiteManager(): Promise<void> {
    const raw = promptUser(t('Paste session URL:'), 'sftp://');
    if (!raw || raw.trim() === 'sftp://') return;
    const session = await parseEnteredSessionUrl(raw);
    if (!session) return;
    state.selectedSite = null;
    fillSiteForm(session);
    toast(t('Loaded session settings from URL.'));
  }

  async function openHostKeysManager(): Promise<void> {
    const hostEl = $('hostKeyAddHost');
    const portEl = $('hostKeyAddPort');
    const typeEl = $('hostKeyAddType');
    const fpEl = $('hostKeyAddFingerprint');
    const searchEl = $('hostKeysSearchInput');
    const statusEl = $('hostKeysStatus');
    if (hostEl) hostEl.value = '';
    if (portEl) portEl.value = '22';
    if (typeEl) typeEl.value = 'ssh-ed25519';
    if (fpEl) fpEl.value = '';
    if (searchEl) searchEl.value = '';
    if (statusEl) statusEl.textContent = '';
    openModal('hostKeysModal');
    await refreshHostKeysManager();
  }

  function renderCachedHostKeys(entries: HostKeyEntry[], isFiltered?: boolean): void {
    const list = $('hostKeysList');
    if (!list) return;
    if (!isFiltered) {
      cachedHostKeysAll = Array.isArray(entries) ? entries.slice() : [];
      const searchEl = $('hostKeysSearchInput');
      const activeQuery = ((searchEl && searchEl.value) || '').trim();
      if (activeQuery) {
        filterCachedHostKeys();
        return;
      }
    }
    list.replaceChildren();
    const statusEl = $('hostKeysStatus');
    if (!Array.isArray(entries) || !entries.length) {
      const empty = doc.createElement('div');
      empty.className = 'site-empty';
      empty.textContent = isFiltered
        ? t('No matching SSH host keys.')
        : t('No cached SSH host keys.');
      list.appendChild(empty);
      if (statusEl && !isFiltered) statusEl.textContent = '';
      return;
    }
    for (const entry of entries) {
      const row = doc.createElement('div');
      row.className = 'site-item';
      const label = doc.createElement('span');
      label.textContent =
        entry.host + ':' + entry.port + ' · ' + entry.key_type + ' · ' + entry.fingerprint;
      label.title = entry.pin || entry.key_type + ' ' + entry.fingerprint;
      row.appendChild(label);
      const copyBtn = doc.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn tiny';
      copyBtn.textContent = t('Copy');
      copyBtn.onclick = () => {
        void copyHostKeyPin(entry.pin || entry.key_type + ' ' + entry.fingerprint);
      };
      row.appendChild(copyBtn);
      const delBtn = doc.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn tiny';
      delBtn.textContent = t('Delete');
      delBtn.onclick = () => {
        void deleteCachedHostKey(entry);
      };
      row.appendChild(delBtn);
      list.appendChild(row);
    }
    if (statusEl) {
      statusEl.textContent = tn(
        '{count} trusted SSH host key.',
        '{count} trusted SSH host keys.',
        entries.length,
        { count: entries.length },
      );
    }
  }

  async function refreshHostKeysManager(): Promise<void> {
    const data = await apiGet<HostKeysApiResponse>('/api/hostkeys');
    if (!data || !data.success) {
      const list = $('hostKeysList');
      const statusEl = $('hostKeysStatus');
      if (list) list.replaceChildren();
      if (statusEl) {
        statusEl.textContent = errorMessage(
          data && data.error,
          t('Cannot read cached SSH host keys.'),
        );
      }
      return;
    }
    renderCachedHostKeys(data.entries || []);
  }

  async function copyHostKeyPin(pin: string): Promise<void> {
    if (!pin) return;
    let copied = false;
    try {
      const clip = getClipboard();
      if (clip) {
        await clip.writeText(pin);
        copied = true;
      }
    } catch (_) {
      copied = false;
    }
    toast(copied ? t('Copied host key pin.') : pin, !copied);
  }

  async function addCachedHostKey(): Promise<void> {
    const hostEl = $('hostKeyAddHost');
    const portEl = $('hostKeyAddPort');
    const typeEl = $('hostKeyAddType');
    const fpEl = $('hostKeyAddFingerprint');
    const host = ((hostEl && hostEl.value) || '').trim();
    const port = parseInt((portEl && portEl.value) || '22', 10) || 22;
    const keyType = ((typeEl && typeEl.value) || 'ssh-ed25519').trim();
    const fingerprint = ((fpEl && fpEl.value) || '').trim();
    const data = await apiPost<HostKeysApiResponse>('/api/hostkeys', {
      action: 'add',
      host,
      port,
      key_type: keyType,
      fingerprint,
    });
    if (!data || !data.success) {
      const statusEl = $('hostKeysStatus');
      if (statusEl) {
        statusEl.textContent = errorMessage(data && data.error, t('Cannot save SSH host key.'));
      }
      return;
    }
    if (hostEl) hostEl.value = '';
    if (fpEl) fpEl.value = '';
    renderCachedHostKeys(data.entries || []);
    toast(t('Saved trusted SSH host key.'));
  }

  async function deleteCachedHostKey(entry: HostKeyEntry): Promise<void> {
    if (!entry) return;
    if (
      !confirmUser(
        t('Remove cached SSH host key for {host} ({type})?', {
          host: entry.host + ':' + entry.port,
          type: entry.key_type,
        }),
      )
    ) {
      return;
    }
    const data = await apiPost<HostKeysApiResponse>('/api/hostkeys', {
      action: 'delete',
      host_port: entry.host_port,
      key_type: entry.key_type,
    });
    if (!data || !data.success) {
      toast(errorMessage(data && data.error, t('Cannot remove SSH host key.')), true);
      return;
    }
    renderCachedHostKeys(data.entries || []);
  }

  async function clearCachedHostKeys(): Promise<void> {
    if (!confirmUser(t('Remove all cached SSH host keys?'))) return;
    const data = await apiPost<HostKeysApiResponse>('/api/hostkeys', { action: 'clear' });
    if (!data || !data.success) {
      toast(errorMessage(data && data.error, t('Cannot clear SSH host keys.')), true);
      return;
    }
    renderCachedHostKeys([]);
    toast(t('Cleared cached SSH host keys.'));
  }

  function filterCachedHostKeys(): void {
    const searchEl = $('hostKeysSearchInput');
    const query = ((searchEl && searchEl.value) || '').trim().toLowerCase();
    if (!query) {
      renderCachedHostKeys(cachedHostKeysAll, false);
      return;
    }
    const filtered = cachedHostKeysAll.filter((entry) => {
      const hay = [entry.host, String(entry.port || ''), entry.key_type, entry.fingerprint]
        .join(' ')
        .toLowerCase();
      return hay.includes(query);
    });
    renderCachedHostKeys(filtered, true);
  }

  async function submitKnownHostsImport(payload: Record<string, unknown>): Promise<void> {
    const data = await apiPost<HostKeysApiResponse>('/api/hostkeys', payload);
    const statusEl = $('hostKeysStatus');
    if (!data || !data.success) {
      const msg = errorMessage(data && data.error, t('Cannot import OpenSSH known_hosts.'));
      if (statusEl) statusEl.textContent = msg;
      toast(msg, true);
      return;
    }
    renderCachedHostKeys(data.entries || []);
    const summary = t('Imported {imported} SSH host key(s) ({skipped} skipped).', {
      imported: data.imported || 0,
      skipped: data.skipped || 0,
    });
    if (statusEl) statusEl.textContent = summary;
    toast(summary);
  }

  async function importDefaultKnownHosts(): Promise<void> {
    await submitKnownHostsImport({ action: 'import_known_hosts' });
  }

  function pickKnownHostsFile(): void {
    const inp = $('hostKeysFileInput');
    if (!inp) return;
    inp.value = '';
    inp.click();
  }

  async function handleKnownHostsFilePicked(event?: {
    target?: { files?: ArrayLike<File> | null } | null;
  }): Promise<void> {
    const file = event && event.target && event.target.files && event.target.files[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      toast(t('known_hosts file is too large (limit 2 MiB).'), true);
      return;
    }
    try {
      const content = await file.text();
      await submitKnownHostsImport({ action: 'import_known_hosts', content });
    } catch (_) {
      toast(t('Cannot read the selected known_hosts file.'), true);
    }
  }

  function updateSessionUrlDisplay(): void {
    if (!lastSessionUrlData) return;
    const fmtEl = $('sessionUrlFormat');
    const txtEl = $('sessionUrlText');
    if (!txtEl) return;
    const fmt = (fmtEl && fmtEl.value) || 'url';
    if (fmt === 'script') {
      txtEl.value =
        lastSessionUrlData.script_snippet ||
        lastSessionUrlData.open_command ||
        lastSessionUrlData.url ||
        '';
    } else if (fmt === 'openssh' && lastSessionUrlData.openssh_command) {
      txtEl.value = lastSessionUrlData.openssh_command;
    } else {
      txtEl.value = lastSessionUrlData.url || '';
    }
  }

  async function loadSessionUrl(): Promise<void> {
    const tab = activeTab();
    if (!tab) return;
    const pwEl = $('urlIncludePassword');
    const include = pwEl && pwEl.checked ? '1' : '0';
    const data = await apiGet<SessionUrlApiResponse>(
      '/api/session/url?tab=' + encodeURIComponent(tab.id) + '&password=' + include,
    );
    const statusEl = $('sessionUrlStatus');
    if (!data.success) {
      if (statusEl) {
        statusEl.textContent = errorMessage(data.error, t('Cannot generate the session URL.'));
      }
      return;
    }
    lastSessionUrlData = data;
    const fmtSel = $('sessionUrlFormat');
    if (fmtSel && fmtSel.options) {
      const sshOpt = Array.from(fmtSel.options).find((o) => o.value === 'openssh');
      if (sshOpt) sshOpt.disabled = !data.openssh_command;
      if (fmtSel.value === 'openssh' && !data.openssh_command) fmtSel.value = 'url';
    }
    updateSessionUrlDisplay();
    if (statusEl) {
      statusEl.textContent = data.include_password
        ? t('The password is part of this URL. Treat it as a secret.')
        : data.has_password
          ? t('Tick the box to include the stored password.')
          : t('This site has no stored password.');
    }
  }

  async function copySessionUrl(): Promise<void> {
    const field = $('sessionUrlText');
    const text = field ? field.value : '';
    if (!text) return;
    let copied = false;
    try {
      const clip = getClipboard();
      if (clip) {
        await clip.writeText(text);
        copied = true;
      }
    } catch (_) {
      // Fall back to selection + execCommand below.
    }
    if (!copied && field) {
      field.focus();
      if (field.select) field.select();
      try {
        copied = doc.execCommand('copy');
      } catch (_) {
        copied = false;
      }
    }
    toast(
      copied ? t('Copied the session URL.') : t('Select the URL and copy it yourself.'),
      !copied,
    );
  }

  function clearPickedImportFile(): void {
    importPickedFile = null;
    const inp = $('importFileInput');
    if (inp) inp.value = '';
  }

  function decodeUtf16Units(bytes: Uint8Array, littleEndian: boolean): string {
    const decoder = typeof TextDecoder !== 'undefined' ? TextDecoder : null;
    if (decoder) {
      return new decoder(littleEndian ? 'utf-16le' : 'utf-16be').decode(bytes);
    }
    let out = '';
    const end = bytes.length - (bytes.length % 2);
    for (let i = 0; i < end; i += 2) {
      const b0 = bytes[i] ?? 0;
      const b1 = bytes[i + 1] ?? 0;
      const code = littleEndian ? b0 | (b1 << 8) : (b0 << 8) | b1;
      out += String.fromCharCode(code);
    }
    return out;
  }

  async function readPickedTextFile(file: File): Promise<string> {
    if (file && typeof file.arrayBuffer === 'function') {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
        return decodeUtf16Units(bytes.subarray(2), true);
      }
      if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
        return decodeUtf16Units(bytes.subarray(2), false);
      }
      if (typeof TextDecoder !== 'undefined') {
        return new TextDecoder('utf-8').decode(bytes);
      }
      let utf8 = '';
      for (let i = 0; i < bytes.length; i++) utf8 += String.fromCharCode(bytes[i] ?? 0);
      try {
        return decodeURIComponent(escape(utf8));
      } catch (_) {
        return utf8;
      }
    }
    if (file && typeof file.text === 'function') return await file.text();
    return await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(reader.error || new Error('Cannot read file'));
      reader.readAsText(file);
    });
  }

  async function handleImportFilePicked(event?: {
    target?: { files?: ArrayLike<File> | null; value: string } | null;
  }): Promise<void> {
    const input = event && event.target ? event.target : $('importFileInput');
    const file = input && input.files && input.files[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      toast(t('The import source exceeds the 2 MiB limit.'), true);
      if (input) input.value = '';
      return;
    }
    try {
      const content = await readPickedTextFile(file);
      const fname = file.name || '';
      const srcEl = $('importSource');
      if (srcEl) {
        if (/\.xml$/i.test(fname) || /^\s*<\?xml|^\s*<FileZilla/i.test(content)) {
          srcEl.value = 'filezilla';
        } else if (/\.ini$/i.test(fname) || /^\s*\[Sessions\\/im.test(content)) {
          srcEl.value = 'ini';
        } else if (
          /\.reg$/i.test(fname) ||
          /Windows Registry Editor|REGEDIT4|\\SimonTatham\\PuTTY\\Sessions\\/i.test(content)
        ) {
          srcEl.value = 'putty';
        } else if (
          /^rclone\.conf$/i.test(fname) ||
          (/^\s*\[[^\]]+\]/m.test(content) && /^\s*type\s*=\s*(sftp|ftp|webdav)\b/im.test(content))
        ) {
          srcEl.value = 'rclone';
        }
      }
      importPickedFile = { name: file.name || 'imported', content };
      const pathEl = $('importPath');
      if (pathEl) pathEl.value = importPickedFile.name;
      await scanImportSource();
    } catch (err) {
      const msg = err instanceof Error ? err.message : undefined;
      toast(errorMessage(msg, t('Cannot read the import source.')), true);
    }
  }

  async function openImportSessions(): Promise<void> {
    clearPickedImportFile();
    const pathEl = $('importPath');
    const owEl = $('importOverwrite');
    const listEl = $('importList');
    const statusEl = $('importStatus');
    if (pathEl) pathEl.value = '';
    if (owEl) owEl.checked = false;
    if (listEl) listEl.innerHTML = '';
    if (statusEl) statusEl.textContent = '';
    openModal('importSessionsModal');
    await scanImportSource();
  }

  async function scanImportSource(): Promise<void> {
    const srcEl = $('importSource');
    const pathEl = $('importPath');
    const listEl = $('importList');
    const statusEl = $('importStatus');
    const source = srcEl ? srcEl.value : '';
    const path = pathEl ? pathEl.value.trim() : '';
    const picked = importPickedFile ? Object.assign({}, importPickedFile) : null;
    const request = ++importScanRequest;
    importScan = null;
    if (listEl) listEl.innerHTML = '';
    if (statusEl) statusEl.textContent = t('Reading...');
    let data: SessionImportApiResponse;
    if (picked) {
      data = await apiPost<SessionImportApiResponse>('/api/sessions/import', {
        source,
        file_name: picked.name,
        content: picked.content,
        scan_only: true,
      });
    } else {
      const query =
        '/api/sessions/import?source=' +
        encodeURIComponent(source) +
        (path ? '&path=' + encodeURIComponent(path) : '');
      data = await apiGet<SessionImportApiResponse>(query);
    }
    const curSource = srcEl ? srcEl.value : '';
    const curPath = pathEl ? pathEl.value.trim() : '';
    if (request !== importScanRequest || source !== curSource || path !== curPath) return;
    if (!data || !data.success || !(data.sources || []).length) {
      if (statusEl) {
        statusEl.textContent = errorMessage(
          data && data.error,
          t('Cannot read the import source.'),
        );
      }
      return;
    }
    const record = data.sources && data.sources[0];
    if (!record) return;
    if (record.exists && typeof record.fingerprint === 'string') {
      importScan = picked
        ? {
            source,
            path,
            fileName: picked.name,
            content: picked.content,
            fingerprint: record.fingerprint,
          }
        : { source, path, fingerprint: record.fingerprint };
    }
    renderImportSource(record);
  }

  function renderImportSource(record: ImportSourceRecord): void {
    const list = $('importList');
    const statusEl = $('importStatus');
    if (!list) return;
    list.innerHTML = '';
    const status: string[] = [];
    if (!record.exists) {
      status.push(record.error || t('The file does not exist.'));
    } else {
      status.push(
        t('{count} site(s) in {path}.', {
          count: (record.entries || []).length,
          path: record.path || '',
        }),
      );
    }
    for (const entry of record.entries || []) {
      const row = doc.createElement('label');
      row.className = 'site-item';
      row.style.cursor = 'pointer';
      const box = doc.createElement('input');
      box.type = 'checkbox';
      box.checked = true;
      box.dataset.name = entry.name;
      row.appendChild(box);
      const label = doc.createElement('span');
      const remoteDirSuffix =
        entry.remote_dir && entry.remote_dir !== '/' ? entry.remote_dir : '';
      const localDirSuffix = entry.local_dir ? ' (' + entry.local_dir + ')' : '';
      const extKeySuffix =
        importPickedFile && entry.has_external_key
          ? ' [' + t('external key omitted') + ']'
          : '';
      label.textContent =
        entry.name +
        ' — ' +
        (entry.protocol || '') +
        '://' +
        (entry.username ? entry.username + '@' : '') +
        (entry.host || '') +
        (entry.port ? ':' + entry.port : '') +
        remoteDirSuffix +
        localDirSuffix +
        extKeySuffix +
        (entry.needs_jump_hostkeys ? ' [' + t('Verify preceding jump host keys in Site Manager before connecting') + ']' : '') +
        (importPickedFile && entry.has_external_jump_key ? ' [' + t('Cannot import uploaded preceding-jump key paths; use a local config or configure manually') + ']' : '');
      row.appendChild(label);
      list.appendChild(row);
    }
    for (const skipped of record.skipped || []) {
      status.push(
        t('Skipped {name}: {reason}', {
          name: skipped.name,
          reason: skipped.reason,
        }),
      );
    }
    if (statusEl) statusEl.textContent = status.join('\n');
  }

  async function runSessionImport(): Promise<void> {
    const srcEl = $('importSource');
    const pathEl = $('importPath');
    const owEl = $('importOverwrite');
    const statusEl = $('importStatus');
    const curSource = srcEl ? srcEl.value : '';
    const curPath = pathEl ? pathEl.value.trim() : '';
    if (!importScan || importScan.source !== curSource || importScan.path !== curPath) {
      toast(t('Refresh the import source before importing.'), true);
      return;
    }
    const boxes = Array.from(
      doc.querySelectorAll('#importList input[type="checkbox"]:checked'),
    ) as HTMLInputElement[];
    const names = boxes
      .map((box) => box.dataset.name)
      .filter((n): n is string => typeof n === 'string');
    if (!names.length) {
      toast(t('Select at least one site to import.'), true);
      return;
    }
    const payload: Record<string, unknown> = {
      source: curSource,
      path: curPath,
      names,
      overwrite: Boolean(owEl && owEl.checked),
      fingerprint: importScan.fingerprint,
    };
    if (typeof importScan.content === 'string') {
      payload.content = importScan.content;
      payload.file_name = importScan.fileName || curPath;
    }
    const result = await apiPost<SessionImportApiResponse>('/api/sessions/import', payload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot import the sites.')), true);
      return;
    }
    await loadSessions();
    const importedList = result.imported || [];
    const imported = importedList.length;
    toast(tn('Imported {count} site.', 'Imported {count} sites.', imported, { count: imported }));
    const status: string[] = [];
    if (imported) {
      status.push(t('Imported: {names}', { names: importedList.join(', ') }));
    }
    if (Array.isArray(result.omitted_keys) && result.omitted_keys.length) {
      status.push(
        t('External SSH key paths omitted for uploaded file: {names}', {
          names: result.omitted_keys.join(', '),
        }),
      );
    }
    for (const skipped of result.skipped || []) {
      status.push(
        t('Skipped {name}: {reason}', {
          name: skipped.name,
          reason: skipped.reason,
        }),
      );
    }
    if (statusEl) statusEl.textContent = status.join('\n');
  }

  return {
    openSessionUrl,
    openPasteSessionUrl,
    checkNativeLaunchUrl,
    parseEnteredSessionUrl,
    loadPastedUrlIntoSiteManager,
    connectPastedSessionUrl,
    promptPasteUrlIntoSiteManager,
    openHostKeysManager,
    renderCachedHostKeys,
    refreshHostKeysManager,
    copyHostKeyPin,
    addCachedHostKey,
    deleteCachedHostKey,
    clearCachedHostKeys,
    filterCachedHostKeys,
    submitKnownHostsImport,
    importDefaultKnownHosts,
    pickKnownHostsFile,
    handleKnownHostsFilePicked,
    updateSessionUrlDisplay,
    loadSessionUrl,
    copySessionUrl,
    clearPickedImportFile,
    decodeUtf16Units,
    readPickedTextFile,
    handleImportFilePicked,
    openImportSessions,
    scanImportSource,
    renderImportSource,
    runSessionImport,
  };
}

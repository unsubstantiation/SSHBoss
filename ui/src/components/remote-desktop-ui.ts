/**
 * Remote desktop (RDP/X2Go) probe, custom installer scripts,
 * SSH desktop tunnels, connection tickets, and KDrive/X2Go viewer controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface RemoteDesktopOptionLike {
  value: string;
  hidden: boolean;
  disabled: boolean;
}

export interface RemoteDesktopElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  hidden: boolean;
  open?: boolean;
  textContent: string | null;
  innerHTML: string;
  clientWidth?: number;
  clientHeight?: number;
  style: { display: string };
  options: ArrayLike<RemoteDesktopOptionLike>;
  selectedOptions: ArrayLike<RemoteDesktopOptionLike>;
  appendChild(child: Node): Node;
}

export interface RemoteDesktopTabLike {
  id: number | string;
  name?: string;
  connected?: boolean;
  session?: {
    protocol?: string;
    host?: string;
    port?: number | string;
  };
}

export interface RemoteDesktopCoreGlobals {
  RdpServiceViewer?: new (
    surface: HTMLElement,
    api: { get(path: string): Promise<unknown>; post(path: string, body: Record<string, unknown>): Promise<unknown> },
    tab: number,
    onError?: (error: Error) => void,
    onFrame?: () => void,
  ) => {
    open(options: { tab: number; host: string; port: number; username: string; password: string; domain?: string; width: number; height: number; via_ssh: boolean; ca_pem?: string }): Promise<void>;
    close(): void;
  };
  androidDesktopViewerUri?(kind: string, endpoint: string, tunneled: boolean): string | null;
  ForegroundTransferBridge?: new () => {
    isRunning?: boolean;
    start?(label: string, count: number): Promise<unknown>;
    stop?(): Promise<unknown>;
  };
  openExternalUri?(uri: string): Promise<boolean>;
  writeNativeClipboardText?(text: string, win?: Window): Promise<boolean>;
  readNativeClipboardText?(win?: Window): Promise<string | null>;
  KDriveViewerSession?: new (
    surface: unknown,
    transport: {
      sendInput(event: unknown): Promise<void>;
      resize(w: number, h: number): Promise<void>;
      close(failed?: boolean): void;
      requestMainImage(): Promise<void>;
    },
    callbacks: {
      onSelection?: (text: string) => void;
      onSelectionDemand?: (selection: number) => void;
      onError?: () => void;
    },
  ) => {
    close(): void;
    resize?(w: number, h: number): Promise<void> | void;
    receiveIpc(message: unknown): Promise<void>;
  };
}

export interface RemoteDesktopDeps {
  $(id: string): RemoteDesktopElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: { tabs?: RemoteDesktopTabLike[]; activeTab?: number | string | null };
  hostCaps(): { platform?: string; desktopLaunchers?: boolean } | null | undefined;
  setScriptEditorValue(id: string, value: string): void;
  getScriptEditorValue(id: string): string;
  normalizeScriptText(text: string): string;
  utf8ToBase64(text: string): string;
  openTerminal(
    tabId: number,
    inPage?: boolean,
    initialCommand?: string,
    opts?: { forceSsh?: boolean },
  ): Promise<boolean>;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(raw: unknown, fallback: string): string;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  win?: Window & { SSHBossCore?: RemoteDesktopCoreGlobals };
  doc?: Document;
  confirmDialog?: (message: string) => boolean;
}

interface DesktopCheckData {
  success?: boolean;
  error?: string;
  reason?: string;
  available?: boolean;
  checked?: boolean;
  via_ssh?: boolean;
  can_install?: boolean;
  desktop?: string;
  desktop_checked?: boolean;
  install_script?: string;
  default_install_script?: string;
  is_custom?: boolean;
  xfce_install_script?: string;
  default_xfce_install_script?: string;
  xfce_is_custom?: boolean;
}

interface LoadedScriptMeta {
  success?: boolean;
  error?: unknown;
  target: string;
  install_script?: string;
  default_install_script?: string;
  is_custom?: boolean;
}

interface X2GoViewerRun {
  tab: number;
  opened: boolean;
  cancelled: boolean;
  failed?: boolean;
  closeSent: boolean;
  resumed?: boolean;
  generation?: string;
  timer: ReturnType<typeof setTimeout> | null;
  viewer: {
    close(): void;
    resize?(w: number, h: number): Promise<void> | void;
    receiveIpc(message: unknown): Promise<void>;
  } | null;
  writes: Promise<void>;
  allowClipboard: boolean;
  resizeObserver: ResizeObserver | null;
  resizeTimer: ReturnType<typeof setTimeout> | null;
  removeResizeListener: (() => void) | null;
  width: number;
  height: number;
}

export function createRemoteDesktopController(deps: RemoteDesktopDeps) {
  const {
    $, t, state, hostCaps, setScriptEditorValue, getScriptEditorValue,
    normalizeScriptText, utf8ToBase64, openTerminal, openModal, closeModal,
    toast, errorMessage, apiGet, apiPost,
  } = deps;
  const getWin = (): Window & { SSHBossCore?: RemoteDesktopCoreGlobals } =>
    deps.win ?? (window as Window & { SSHBossCore?: RemoteDesktopCoreGlobals });
  const getDoc = (): Document => deps.doc ?? document;
  const askConfirm = (msg: string): boolean =>
    deps.confirmDialog ? deps.confirmDialog(msg) : confirm(msg);

  const SSH_DESKTOP_CARRIER_PROTOCOLS = ['sftp', 'scp', 'ssh', 'x2go'];

  const remoteDesktopState: {
    lastCheck: {
      data: DesktopCheckData;
      tabId: number;
      kind: string;
      host: string;
      port: number;
    } | null;
    generation: number;
    defaultPort: string;
    selectedTab: string;
    autoHost: string;
    scriptDirty?: boolean;
    loadedScriptMeta?: LoadedScriptMeta | null;
  } = { lastCheck: null, generation: 0, defaultPort: '', selectedTab: '', autoHost: '' };

  function tabProtocol(tab: RemoteDesktopTabLike | undefined): string {
    return ((tab && tab.session && tab.session.protocol) || '').toLowerCase();
  }

  function sshPortForTab(tab: RemoteDesktopTabLike | undefined): string {
    if (tab && tab.session && SSH_DESKTOP_CARRIER_PROTOCOLS.includes(tabProtocol(tab))) {
      const parsed = parseInt(String(tab.session.port ?? ''), 10);
      if (parsed >= 1 && parsed <= 65535) return String(parsed);
    }
    return '22';
  }

  function resetX2GoSessionPicker(): void {
    const sel = $('x2goSessionSelect');
    if (!sel) return;
    const d = getDoc();
    sel.innerHTML = '';
    const freshOpt = d.createElement('option');
    freshOpt.value = '';
    freshOpt.textContent = t('Start new X2Go session');
    sel.appendChild(freshOpt);
  }

  let cachedDesktopRecommendations: string | null = null;
  let androidDesktopTunnelKeepalive: {
    isRunning?: boolean;
    start?(label: string, count: number): Promise<unknown>;
    stop?(): Promise<unknown>;
  } | null = null;
  let activeDesktopTunnel: {
    tunnel_id: string | null;
    tab: number | null;
    kind: string;
  } | null = null;
  let x2goViewerRun: X2GoViewerRun | null = null;
  let rdpViewerRun: { tab: number; host: string; port: number; viaSsh: boolean; viewer: { close(): void } | null } | null = null;

  function isAndroidDesktopTunnelKeepaliveRunning(): boolean {
    return !!(androidDesktopTunnelKeepalive && androidDesktopTunnelKeepalive.isRunning);
  }

  function openRemoteDesktop(requestedTab: number | string | null = null): void {
    const d = getDoc();
    const caps = hostCaps();
    // X2Go uses our built-in viewer, not an external Android viewer app.
    const androidDesktopOptions = ['rdp', 'x2go'];
    const kindSelect = $('remoteDesktopKind');
    if (kindSelect) {
      for (const option of Array.from(kindSelect.options)) {
        const unavailable = caps && caps.platform === 'android' && !androidDesktopOptions.includes(option.value);
        option.hidden = !!unavailable;
        option.disabled = !!unavailable;
      }
      if (kindSelect.selectedOptions[0]?.disabled) kindSelect.value = 'rdp';
    }
    const tabs = (state.tabs || []).filter(tb =>
      tb.session && ['sftp', 'scp', 'ssh', 'rdp', 'x2go'].includes((tb.session.protocol || '').toLowerCase()),
    );
    const sel = $('remoteDesktopTab');
    if (sel) {
      sel.innerHTML = '';
      if (!tabs.length) {
        const opt = d.createElement('option');
        opt.value = '';
        opt.textContent = t('No SSH session — connect first');
        sel.appendChild(opt);
      } else {
        tabs.forEach(tb => {
          const opt = d.createElement('option');
          opt.value = String(tb.id);
          opt.textContent = (tb.name || '') + ' (' + ((tb.session && tb.session.host) || '') + ')';
          sel.appendChild(opt);
        });
        if (requestedTab !== null && tabs.some(tb => String(tb.id) === String(requestedTab))) {
          sel.value = String(requestedTab);
        } else if (state.activeTab && tabs.some(tb => String(tb.id) === String(state.activeTab))) {
          sel.value = String(state.activeTab);
        } else {
          const fallbackTab =
            tabs.find(tb => tb.connected && SSH_DESKTOP_CARRIER_PROTOCOLS.includes(tabProtocol(tb))) ||
            tabs.find(tb => tb.connected) ||
            tabs[0];
          sel.value = fallbackTab ? String(fallbackTab.id) : '';
        }
      }
    }
    const selected = sel ? tabs.find(tab => String(tab.id) === sel.value) : undefined;
    const selectedProto = tabProtocol(selected);
    if (kindSelect && selectedProto && ['rdp', 'x2go'].includes(selectedProto)) {
      const candidateOption = Array.from(kindSelect.options).find(o => o.value === selectedProto);
      if (candidateOption && !candidateOption.disabled) kindSelect.value = selectedProto;
    }
    const hostEl = $('remoteDesktopHost');
    const portEl = $('remoteDesktopPort');
    const statusEl = $('remoteDesktopStatus');
    const promptEl = $('remoteDesktopPrompt');
    const installStatusEl = $('remoteDesktopInstallStatus');
    if (hostEl) {
      hostEl.value = (selectedProto && ['rdp'].includes(selectedProto) && selected?.session)
        ? (selected.session.host || '')
        : '';
    }
    if (portEl) {
      portEl.value = (selectedProto && ['rdp'].includes(selectedProto) && selected?.session?.port)
        ? String(selected.session.port)
        : '';
    }
    remoteDesktopState.autoHost = hostEl ? hostEl.value : '';
    remoteDesktopState.defaultPort = portEl ? portEl.value : '';
    resetX2GoSessionPicker();
    if (statusEl) statusEl.textContent = '';
    setScriptEditorValue('remoteDesktopScript', '');
    remoteDesktopState.scriptDirty = false;
    remoteDesktopState.loadedScriptMeta = null;
    updateRemoteDesktopScriptToolbarState();
    if (promptEl) promptEl.style.display = 'none';
    if (installStatusEl) installStatusEl.textContent = '';
    openModal('remoteDesktopModal');
    remoteDesktopKindChanged();
    void refreshActiveDesktopTunnels();
    void loadDesktopRecommendations();
  }

  async function loadDesktopRecommendations(): Promise<void> {
    if (!cachedDesktopRecommendations) {
      try {
        const res = await apiGet<{ success?: boolean; recommendations?: string }>('/api/desktop/recommendations');
        if (res && res.success && typeof res.recommendations === 'string') {
          cachedDesktopRecommendations = res.recommendations;
        }
      } catch (_) { /* ignore */ }
    }
    updateDesktopRecommendationHint();
  }

  function updateDesktopRecommendationHint(): void {
    const el = $('remoteDesktopViewerHint');
    if (!el) return;
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    const ticketBtn = $('remoteDesktopTicketBtn');
    const rdpBtn = $('remoteDesktopBuiltinRdpBtn');
    if (rdpBtn) rdpBtn.style.display = kind === 'rdp' ? 'inline-block' : 'none';
    if (ticketBtn) {
      ticketBtn.style.display = ['rdp'].includes(kind) ? 'inline-block' : 'none';
    }
    if (!cachedDesktopRecommendations) { el.textContent = ''; return; }
    const prefixMap: Record<string, string> = { rdp: 'RDP', x2go: 'X2Go' };
    const needle = prefixMap[kind] || kind.toUpperCase();
    const line = cachedDesktopRecommendations
      .split(/\r?\n/)
      .map(s => s.trim())
      .find(s => s.startsWith(needle + ':') || s.startsWith(needle + ' ') || s.includes(needle + ':'));
    el.textContent = line || '';
  }

  async function refreshActiveDesktopTunnels(): Promise<void> {
    try {
      const res = await apiGet<{
        success?: boolean;
        tunnels?: Array<{ tunnel_id: string; tab?: number }>;
      }>('/api/desktop/tunnels');
      if (!res || !res.success || !Array.isArray(res.tunnels)) return;
      const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10) || null;
      const match = res.tunnels.find(item => !selectedTab || item.tab === selectedTab) || res.tunnels[0] || null;
      const closeBtn = $('remoteDesktopCloseTunnelBtn');
      if (match) {
        activeDesktopTunnel = {
          tunnel_id: match.tunnel_id,
          tab: match.tab || selectedTab,
          kind: $('remoteDesktopKind')?.value || 'rdp',
        };
        if (closeBtn) closeBtn.style.display = 'inline-block';
      } else if (!activeDesktopTunnel && closeBtn) {
        closeBtn.style.display = 'none';
      }
    } catch (_) { /* ignore */ }
  }

  function triggerDesktopTicketDownload(content: string, _ext?: string, targetLabel?: string): boolean {
    if (!content || typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
      return false;
    }
    const safeBase = String(targetLabel || 'desktop').replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'desktop';
    const safeExt = '.rdp';
    const mime = 'application/x-rdp';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const d = getDoc();
    const link = d.createElement('a');
    link.href = url;
    link.download = 'sshboss-' + safeBase + safeExt;
    d.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => { try { URL.revokeObjectURL(url); } catch (_) { /* ignore */ } }, 1000);
    return true;
  }

  async function downloadRemoteDesktopTicket(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    if (!selectedTab) { toast(t('No SSH session selected.'), true); return; }
    if (!['rdp'].includes(kind)) {
      toast(t('Connection tickets are available for RDP.'), true);
      return;
    }
    const host = $('remoteDesktopHost')?.value || '';
    const port = parseInt($('remoteDesktopPort')?.value || '', 10) || 0;
    const tunnelViaSsh = !!$('remoteDesktopTunnel')?.checked;
    const res = await apiPost<{
      success?: boolean;
      error?: unknown;
      ticket?: { file_content?: string; file_extension?: string; target?: string };
    }>('/api/desktop/ticket', {
      tab: selectedTab,
      kind,
      host,
      port,
      tunnel_via_ssh: tunnelViaSsh,
    });
    if (!res || !res.success || !res.ticket || !res.ticket.file_content) {
      toast(errorMessage(res && res.error, t('Cannot build desktop connection ticket.')), true);
      return;
    }
    const downloaded = triggerDesktopTicketDownload(
      res.ticket.file_content,
      res.ticket.file_extension,
      res.ticket.target || host || kind,
    );
    if (downloaded) {
      toast(t('Downloaded {kind} connection ticket.', { kind: kind.toUpperCase() }));
    }
  }

  function activeRemoteDesktopScriptInfo(): {
    target: string;
    combined: boolean;
    savedScript: string;
    defaultScript: string;
    isCustom: boolean;
  } {
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    const previous = remoteDesktopState.lastCheck;
    const meta = remoteDesktopState.loadedScriptMeta;
    if (previous && previous.data) {
      const d = previous.data;
      const desktopMissing = previous.kind === 'x2go' && d.desktop_checked === true && !d.desktop;
      if (previous.kind === 'x2go' && d.available && desktopMissing) {
        return {
          target: 'x2go_xfce',
          combined: false,
          savedScript: normalizeScriptText(d.xfce_install_script || ''),
          defaultScript: normalizeScriptText(d.default_xfce_install_script || d.xfce_install_script || ''),
          isCustom: !!d.xfce_is_custom,
        };
      }
      if (previous.kind === 'x2go' && !d.available && desktopMissing && $('remoteDesktopXfce')?.checked) {
        const s1 = normalizeScriptText(d.install_script || '');
        const s2 = normalizeScriptText(d.xfce_install_script || '');
        return {
          target: 'x2go',
          combined: true,
          savedScript: [s1, s2].filter(Boolean).join('\n\n'),
          defaultScript: [normalizeScriptText(d.default_install_script || s1), normalizeScriptText(d.default_xfce_install_script || s2)].filter(Boolean).join('\n\n'),
          isCustom: !!(d.is_custom || d.xfce_is_custom),
        };
      }
      return {
        target: previous.kind,
        combined: false,
        savedScript: normalizeScriptText(d.install_script || ''),
        defaultScript: normalizeScriptText(d.default_install_script || d.install_script || ''),
        isCustom: !!d.is_custom,
      };
    }
    if (meta && meta.target === kind) {
      return {
        target: meta.target,
        combined: false,
        savedScript: normalizeScriptText(meta.install_script || ''),
        defaultScript: normalizeScriptText(meta.default_install_script || meta.install_script || ''),
        isCustom: !!meta.is_custom,
      };
    }
    return { target: kind, combined: false, savedScript: '', defaultScript: '', isCustom: false };
  }

  function updateRemoteDesktopScriptToolbarState(): void {
    const current = getScriptEditorValue('remoteDesktopScript');
    const info = activeRemoteDesktopScriptInfo();
    const stateEl = $('remoteDesktopScriptState');
    const saveBtn = $('remoteDesktopSaveScriptBtn');
    const resetBtn = $('remoteDesktopResetScriptBtn');
    const modified = !!current && (!info.savedScript || current !== info.savedScript);
    if (stateEl) {
      if (!current.trim()) stateEl.textContent = '';
      else if (info.combined) stateEl.textContent = t('Combined X2Go + XFCE preview (untick XFCE or use Preferences to save separately)');
      else if (modified) stateEl.textContent = t('Edited (unsaved)');
      else if (info.isCustom) stateEl.textContent = t('Custom saved script');
      else stateEl.textContent = t('Default script');
    }
    if (saveBtn) saveBtn.disabled = info.combined || !current.trim() || (!modified && !info.isCustom);
    if (resetBtn) resetBtn.disabled = (!current.trim() && !info.isCustom && !info.defaultScript);
  }

  function onRemoteDesktopScriptInput(): void {
    const el = $('remoteDesktopScript');
    if (el) el.textContent = el.value;
    remoteDesktopState.scriptDirty = true;
    updateRemoteDesktopScriptToolbarState();
  }

  async function loadRemoteDesktopScriptForEdit(): Promise<boolean> {
    const info = activeRemoteDesktopScriptInfo();
    const target = info.target || $('remoteDesktopKind')?.value || 'rdp';
    try {
      const data = await apiGet<{
        success?: boolean;
        error?: unknown;
        install_script?: string;
        default_install_script?: string;
        is_custom?: boolean;
      }>('/api/desktop/install-script?kind=' + encodeURIComponent(target));
      if (!data || !data.success) {
        toast(errorMessage(data && data.error, t('Cannot load the installer script.')), true);
        return false;
      }
      remoteDesktopState.loadedScriptMeta = Object.assign({}, data, { target });
      remoteDesktopState.scriptDirty = false;
      setScriptEditorValue('remoteDesktopScript', data.install_script || '');
      const detailsEl = $('remoteDesktopScriptDetails');
      if (detailsEl) detailsEl.open = true;
      updateRemoteDesktopScriptToolbarState();
      return true;
    } catch (e) {
      toast(t('Cannot reach the SSHBoss backend: {error}', { error: String(e) }), true);
      return false;
    }
  }

  async function saveCustomRemoteDesktopScript(): Promise<boolean> {
    const info = activeRemoteDesktopScriptInfo();
    if (info.combined) {
      toast(t('Untick "Also install XFCE" to save the X2Go script, or customize XFCE in Preferences.'), true);
      return false;
    }
    const script = getScriptEditorValue('remoteDesktopScript');
    if (!script.trim() || script.includes('\0')) {
      toast(t('Installer script must not be empty.'), true);
      return false;
    }
    try {
      const data = await apiPost<{
        success?: boolean;
        error?: unknown;
        install_script?: string;
        default_install_script?: string;
        is_custom?: boolean;
      }>('/api/desktop/install-script', { kind: info.target, script });
      if (!data || !data.success) {
        toast(errorMessage(data && data.error, t('Cannot store the custom installer script.')), true);
        return false;
      }
      const resolved = normalizeScriptText(data.install_script || script);
      remoteDesktopState.loadedScriptMeta = Object.assign({}, data, { target: info.target });
      if (remoteDesktopState.lastCheck && remoteDesktopState.lastCheck.data) {
        if (info.target === 'x2go_xfce') {
          remoteDesktopState.lastCheck.data.xfce_install_script = resolved;
          remoteDesktopState.lastCheck.data.default_xfce_install_script = data.default_install_script || remoteDesktopState.lastCheck.data.default_xfce_install_script;
          remoteDesktopState.lastCheck.data.xfce_is_custom = !!data.is_custom;
        } else if (remoteDesktopState.lastCheck.kind === info.target) {
          remoteDesktopState.lastCheck.data.install_script = resolved;
          remoteDesktopState.lastCheck.data.default_install_script = data.default_install_script || remoteDesktopState.lastCheck.data.default_install_script;
          remoteDesktopState.lastCheck.data.is_custom = !!data.is_custom;
        }
      }
      remoteDesktopState.scriptDirty = false;
      setScriptEditorValue('remoteDesktopScript', resolved);
      updateRemoteDesktopScriptToolbarState();
      toast(data.is_custom ? t('Custom installer script saved.') : t('Default installer script restored.'));
      return true;
    } catch (e) {
      toast(t('Cannot reach the SSHBoss backend: {error}', { error: String(e) }), true);
      return false;
    }
  }

  async function resetCustomRemoteDesktopScript(): Promise<boolean> {
    const info = activeRemoteDesktopScriptInfo();
    try {
      if (info.combined) {
        await apiPost('/api/desktop/install-script', { kind: 'x2go', reset: true });
        await apiPost('/api/desktop/install-script', { kind: 'x2go_xfce', reset: true });
        if (remoteDesktopState.lastCheck && remoteDesktopState.lastCheck.data) {
          const d = remoteDesktopState.lastCheck.data;
          if (d.default_install_script) d.install_script = d.default_install_script;
          if (d.default_xfce_install_script) d.xfce_install_script = d.default_xfce_install_script;
          d.is_custom = false;
          d.xfce_is_custom = false;
        }
        remoteDesktopState.scriptDirty = false;
        updateRemoteDesktopScript();
        toast(t('Default installer script restored.'));
        return true;
      }
      const data = await apiPost<{
        success?: boolean;
        install_script?: string;
        default_install_script?: string;
        is_custom?: boolean;
      }>('/api/desktop/install-script', { kind: info.target, reset: true });
      if (data && data.success) {
        const resolved = normalizeScriptText(data.install_script || '');
        remoteDesktopState.loadedScriptMeta = Object.assign({}, data, { target: info.target });
        if (remoteDesktopState.lastCheck && remoteDesktopState.lastCheck.data) {
          const d = remoteDesktopState.lastCheck.data;
          if (info.target === 'x2go_xfce') {
            d.xfce_install_script = resolved;
            d.xfce_is_custom = false;
          } else if (remoteDesktopState.lastCheck.kind === info.target) {
            d.install_script = resolved;
            d.is_custom = false;
          }
        }
        remoteDesktopState.scriptDirty = false;
        setScriptEditorValue('remoteDesktopScript', resolved);
        updateRemoteDesktopScriptToolbarState();
        toast(t('Default installer script restored.'));
        return true;
      }
      return false;
    } catch (_) {
      remoteDesktopState.scriptDirty = false;
      updateRemoteDesktopScript();
      return false;
    }
  }

  function resetRemoteDesktopCheckState(): void {
    remoteDesktopState.lastCheck = null;
    remoteDesktopState.scriptDirty = false;
    remoteDesktopState.loadedScriptMeta = null;
    remoteDesktopState.generation++;
    const promptEl = $('remoteDesktopPrompt');
    const installBtn = $('remoteDesktopInstallBtn');
    const xfceChoice = $('remoteDesktopXfceChoice');
    const xfceBox = $('remoteDesktopXfce');
    const statusEl = $('remoteDesktopStatus');
    if (promptEl) promptEl.style.display = 'none';
    if (installBtn) installBtn.disabled = true;
    if (xfceChoice) xfceChoice.hidden = true;
    if (xfceBox) xfceBox.checked = false;
    setScriptEditorValue('remoteDesktopScript', '');
    updateRemoteDesktopScriptToolbarState();
    if (statusEl) statusEl.textContent = '';
  }

  function syncRemoteDesktopControls(kind: string, tab: RemoteDesktopTabLike | undefined): void {
    const hostEl = $('remoteDesktopHost');
    const portEl = $('remoteDesktopPort');
    const proto = tabProtocol(tab);
    if (kind === 'x2go') {
      const sshPort = sshPortForTab(tab);
      // X2Go runs exclusively over the selected SSH session; stale or RDP
      // host/port values cannot be used and cause port/host mismatch errors.
      if (hostEl) {
        hostEl.value = '';
        hostEl.disabled = true;
      }
      remoteDesktopState.autoHost = '';
      if (portEl) {
        portEl.value = sshPort;
        portEl.disabled = true;
      }
      remoteDesktopState.defaultPort = sshPort;
    } else {
      const rdpDefaultPort = proto === 'rdp' && tab?.session?.port
        ? String(tab.session.port)
        : '3389';
      if (hostEl) {
        hostEl.disabled = false;
        if (proto === 'rdp') {
          if (!hostEl.value || hostEl.value === remoteDesktopState.autoHost) {
            hostEl.value = tab?.session?.host || '';
            remoteDesktopState.autoHost = hostEl.value;
          }
        } else if (remoteDesktopState.autoHost && hostEl.value === remoteDesktopState.autoHost) {
          hostEl.value = '';
          remoteDesktopState.autoHost = '';
        }
      }
      if (portEl) {
        portEl.disabled = false;
        if (!portEl.value || portEl.value === remoteDesktopState.defaultPort) {
          portEl.value = rdpDefaultPort;
        }
      }
      remoteDesktopState.defaultPort = rdpDefaultPort;
    }
    const x2goRow = $('x2goSessionRow');
    const tunnelRow = $('remoteDesktopTunnelRow');
    if (x2goRow) x2goRow.style.display = kind === 'x2go' ? 'block' : 'none';
    if (tunnelRow) tunnelRow.style.display = ['rdp'].includes(kind) ? 'flex' : 'none';
    updateDesktopRecommendationHint();
  }

  function remoteDesktopSelectionChanged(): void {
    const sel = $('remoteDesktopTab');
    const nextTabVal = sel ? (sel.value || '') : '';
    if (nextTabVal !== remoteDesktopState.selectedTab) {
      remoteDesktopState.selectedTab = nextTabVal;
      const tab = (state.tabs || []).find(item => String(item.id) === nextTabVal);
      const proto = tabProtocol(tab);
      const kindSelect = $('remoteDesktopKind');
      if (kindSelect && (proto === 'rdp' || proto === 'x2go')) {
        const candidateOption = Array.from(kindSelect.options).find(o => o.value === proto);
        if (candidateOption && !candidateOption.disabled) kindSelect.value = proto;
      }
      const kind = kindSelect?.value || 'rdp';
      resetX2GoSessionPicker();
      syncRemoteDesktopControls(kind, tab);
      resetRemoteDesktopCheckState();
      void refreshActiveDesktopTunnels();
      if (parseInt(nextTabVal, 10)) void checkRemoteDesktop();
      return;
    }
    resetRemoteDesktopCheckState();
  }

  function remoteDesktopKindChanged(): void {
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    const sel = $('remoteDesktopTab');
    let tabVal = sel ? (sel.value || '') : '';
    let tab = (state.tabs || []).find(item => String(item.id) === tabVal);
    if (kind === 'x2go' && (!tab || !SSH_DESKTOP_CARRIER_PROTOCOLS.includes(tabProtocol(tab))) && sel) {
      const optionIds = new Set(Array.from(sel.options).map(o => o.value).filter(Boolean));
      const candidates = (state.tabs || []).filter(
        item => optionIds.has(String(item.id)) && SSH_DESKTOP_CARRIER_PROTOCOLS.includes(tabProtocol(item)),
      );
      const currentHost = ((tab && tab.session && tab.session.host) || '').toLowerCase();
      const preferred =
        (currentHost && candidates.find(item => item.connected && (item.session?.host || '').toLowerCase() === currentHost)) ||
        candidates.find(item => item.connected) ||
        (currentHost && candidates.find(item => (item.session?.host || '').toLowerCase() === currentHost)) ||
        candidates[0];
      if (preferred) {
        tabVal = String(preferred.id);
        sel.value = tabVal;
        tab = preferred;
        resetX2GoSessionPicker();
      }
    }
    remoteDesktopState.selectedTab = tabVal;
    syncRemoteDesktopControls(kind, tab);
    resetRemoteDesktopCheckState();
    if (parseInt(tabVal, 10)) void checkRemoteDesktop();
  }

  function updateRemoteDesktopScript(): void {
    const previous = remoteDesktopState.lastCheck;
    if (!previous || !previous.data) {
      setScriptEditorValue('remoteDesktopScript', '');
      updateRemoteDesktopScriptToolbarState();
      return;
    }
    const data = previous.data;
    const scripts: string[] = [];
    if (!data.available && data.install_script) scripts.push(normalizeScriptText(data.install_script));
    const desktopMissing = previous.kind === 'x2go' && data.desktop_checked === true && !data.desktop;
    const xfceWanted = desktopMissing && (!!data.available || !!$('remoteDesktopXfce')?.checked);
    const xfceNorm = data.xfce_install_script ? normalizeScriptText(data.xfce_install_script) : '';
    if (xfceWanted && xfceNorm) scripts.push(xfceNorm);
    if (remoteDesktopState.scriptDirty && !data.available && desktopMissing && xfceNorm) {
      const cur = getScriptEditorValue('remoteDesktopScript');
      if (xfceWanted && !cur.includes(xfceNorm.trim())) {
        setScriptEditorValue('remoteDesktopScript', cur ? (cur + '\n\n' + xfceNorm) : xfceNorm);
      } else if (!xfceWanted && cur.endsWith('\n\n' + xfceNorm)) {
        setScriptEditorValue('remoteDesktopScript', cur.slice(0, cur.length - ('\n\n' + xfceNorm).length));
      }
    } else {
      setScriptEditorValue('remoteDesktopScript', scripts.join('\n\n'));
    }
    const detailsEl = $('remoteDesktopScriptDetails');
    if (scripts.length && detailsEl) detailsEl.open = true;
    updateRemoteDesktopScriptToolbarState();
  }

  async function checkRemoteDesktop(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    const statusEl = $('remoteDesktopStatus');
    if (!selectedTab) {
      if (statusEl) statusEl.textContent = t('No SSH session selected.');
      return;
    }
    const host = $('remoteDesktopHost')?.value || '';
    const port = parseInt($('remoteDesktopPort')?.value || '', 10) || 0;
    const generation = ++remoteDesktopState.generation;
    remoteDesktopState.lastCheck = null;
    remoteDesktopState.scriptDirty = false;
    const installBtn = $('remoteDesktopInstallBtn');
    const promptEl = $('remoteDesktopPrompt');
    const xfceBox = $('remoteDesktopXfce');
    const xfceChoice = $('remoteDesktopXfceChoice');
    if (installBtn) installBtn.disabled = true;
    if (promptEl) promptEl.style.display = 'none';
    setScriptEditorValue('remoteDesktopScript', '');
    updateRemoteDesktopScriptToolbarState();
    if (statusEl) statusEl.textContent = t('Checking…');
    try {
      const data = await apiPost<DesktopCheckData>('/api/desktop/check', {
        tab: selectedTab,
        kind,
        host,
        port,
        tunnel_via_ssh: !!$('remoteDesktopTunnel')?.checked,
      });
      if (generation !== remoteDesktopState.generation) return;
      remoteDesktopState.lastCheck = { data, tabId: selectedTab, kind, host, port };
      const desktopMissing = kind === 'x2go' && data && data.success && data.desktop_checked === true && !data.desktop;
      const desktopUnknown = kind === 'x2go' && data && data.success && data.desktop_checked !== true;
      if (xfceBox) xfceBox.checked = false;
      if (xfceChoice) xfceChoice.hidden = true;
      if (installBtn) installBtn.textContent = t('Install on server');
      updateRemoteDesktopScript();
      const titleEl = $('remoteDesktopPromptTitle');
      const bodyEl = $('remoteDesktopPromptBody');
      if (data && data.available && !desktopMissing && !desktopUnknown) {
        if (statusEl) {
          statusEl.textContent = kind === 'x2go'
            ? t('KDrive components and {desktop} desktop detected. The built-in viewer is experimental.', { desktop: data.desktop })
            : t('Available — ready to open.');
        }
        if (promptEl) promptEl.style.display = 'none';
      } else if (data && data.available && (desktopMissing || desktopUnknown)) {
        if (statusEl) statusEl.textContent = t('X2Go server is installed.');
        if (titleEl) titleEl.textContent = t('Desktop environment');
        if (bodyEl) {
          bodyEl.textContent = desktopMissing
            ? t('No common X2Go desktop (XFCE, MATE or LXDE) was detected. Another desktop may already be configured. Would you like to install XFCE?')
            : t('The desktop environment could not be checked. No desktop will be installed automatically.');
        }
        if (installBtn) {
          installBtn.textContent = t('Install XFCE');
          installBtn.disabled = !(desktopMissing && data.via_ssh && data.xfce_install_script);
        }
        if (promptEl) promptEl.style.display = 'block';
      } else {
        if (statusEl) statusEl.textContent = data && data.reason ? data.reason : t('Not available on the server.');
        if (titleEl) titleEl.textContent = t('Not available');
        const reason = (data && (data.reason || data.error)) || t('Not available on the server.');
        const canInstall = !!(data && data.success && data.checked && data.via_ssh && data.can_install && data.install_script);
        if (installBtn) installBtn.disabled = !canInstall;
        if (bodyEl) {
          bodyEl.textContent = reason + (canInstall && kind === 'x2go'
            ? "\n\n" + t('Install X2Go server using the configured repositories? A terminal will open for sudo authorization. Review the script before installing.')
              + (desktopMissing ? "\n\n" + t('No common X2Go desktop (XFCE, MATE or LXDE) was detected. Another desktop may already be configured; installing XFCE is optional.')
                : desktopUnknown ? "\n\n" + t('The desktop environment could not be checked. No desktop will be installed automatically.') : '')
            : canInstall ? "\n\n" + t('The selected desktop service is not installed or not reachable. Install it on the server?\n\nThe script auto-detects Debian/Ubuntu (apt), Fedora/RHEL (dnf/yum), Arch (pacman) and openSUSE (zypper) via /etc/os-release, uses sudo when needed and is safe to inspect before running.') : '');
        }
        if (xfceChoice) xfceChoice.hidden = !(canInstall && desktopMissing && data.xfce_install_script);
        if (promptEl) promptEl.style.display = 'block';
      }
    } catch (e) {
      if (statusEl) statusEl.textContent = t('Cannot reach the SSHBoss backend: {error}', { error: String(e) });
    }
  }

  async function closeRemoteDesktopTunnel(): Promise<void> {
    const tunnel = activeDesktopTunnel;
    activeDesktopTunnel = null;
    const closeBtn = $('remoteDesktopCloseTunnelBtn');
    if (closeBtn) closeBtn.style.display = 'none';
    if (androidDesktopTunnelKeepalive && typeof androidDesktopTunnelKeepalive.stop === 'function') {
      try { await androidDesktopTunnelKeepalive.stop(); } catch (_) { /* ignore */ }
      androidDesktopTunnelKeepalive = null;
    }
    if (!tunnel) return;
    await apiPost('/api/desktop/tunnel-close', { tunnel_id: tunnel.tunnel_id, tab: tunnel.tab, kind: tunnel.kind });
    toast(t('Closed the SSH desktop tunnel.'));
  }

  async function refreshX2GoSessions(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const sel = $('x2goSessionSelect');
    if (!sel) return;
    const d = getDoc();
    sel.innerHTML = '';
    const freshOpt = d.createElement('option');
    freshOpt.value = '';
    freshOpt.textContent = t('Start new X2Go session');
    sel.appendChild(freshOpt);
    if (!selectedTab) return;
    const res = await apiPost<{
      success?: boolean;
      sessions?: Array<{ session_id: string; display: string | number; status: string }>;
    }>('/api/x2go/sessions', { tab: selectedTab });
    if (!res || !res.success || !Array.isArray(res.sessions)) return;
    for (const sess of res.sessions) {
      const opt = d.createElement('option');
      opt.value = sess.session_id;
      opt.textContent = sess.session_id + ' (:' + sess.display + ', ' + sess.status + ')';
      sel.appendChild(opt);
    }
  }

  async function terminateSelectedX2GoSession(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const sessionId = $('x2goSessionSelect')?.value || '';
    if (!selectedTab || !sessionId) {
      toast(t('Select an existing X2Go session first.'), true);
      return;
    }
    if (!askConfirm(t('Terminate X2Go session {session}? Unsaved work may be lost.', { session: sessionId }))) return;
    const res = await apiPost<{ success?: boolean; error?: unknown }>('/api/x2go/terminate', {
      tab: selectedTab,
      session_id: sessionId,
    });
    if (!res || !res.success) {
      toast(errorMessage(res && res.error, t('Cannot terminate the X2Go session.')), true);
      return;
    }
    toast(t('Terminated X2Go session {session}.', { session: sessionId }));
    await refreshX2GoSessions();
  }

  async function launchRemoteDesktop(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    if (!selectedTab) { toast(t('No SSH session selected.'), true); return; }
    const host = $('remoteDesktopHost')?.value || '';
    const port = parseInt($('remoteDesktopPort')?.value || '', 10) || 0;
    if (kind === 'x2go') { await openX2GoViewer(selectedTab, host, port); return; }
    const tunnelViaSsh = !!$('remoteDesktopTunnel')?.checked;
    try {
      const data = await apiPost<{
        success?: boolean;
        error?: string;
        install_script?: string;
        tunneled?: boolean;
        tunnel_id?: string;
        local_endpoint?: string;
        ticket?: string;
        file?: string;
        file_content?: string;
        file_extension?: string;
        target?: string;
        url?: string;
        gateway?: string;
      }>('/api/desktop/launch', { tab: selectedTab, kind, host, port, tunnel_via_ssh: tunnelViaSsh });
      if (data && data.success === false && data.install_script) {
        remoteDesktopState.lastCheck = null;
        remoteDesktopState.scriptDirty = false;
        const installBtn = $('remoteDesktopInstallBtn');
        if (installBtn) installBtn.disabled = true;
        setScriptEditorValue('remoteDesktopScript', data.install_script);
        const detailsEl = $('remoteDesktopScriptDetails');
        if (detailsEl) detailsEl.open = true;
        updateRemoteDesktopScriptToolbarState();
        const statusEl = $('remoteDesktopStatus');
        const bodyEl = $('remoteDesktopPromptBody');
        const promptEl = $('remoteDesktopPrompt');
        if (statusEl) statusEl.textContent = data.error || t('Not available');
        if (bodyEl) bodyEl.textContent = (data.error || '') + "\n\n" + (data.install_script || '');
        if (promptEl) promptEl.style.display = 'block';
        return;
      }
      if (!data || !data.success) {
        toast(errorMessage(data && data.error, t('Not available')), true);
        return;
      }
      if (data.tunneled) {
        activeDesktopTunnel = { tunnel_id: data.tunnel_id || null, tab: selectedTab, kind };
        const closeBtn = $('remoteDesktopCloseTunnelBtn');
        if (closeBtn) closeBtn.style.display = 'inline-block';
      }
      const caps = hostCaps();
      const w = getWin();
      if (caps && caps.platform === 'android' && caps.desktopLaunchers) {
        const endpoint = String(data.local_endpoint || '').trim();
        const uri = w.SSHBossCore && typeof w.SSHBossCore.androidDesktopViewerUri === 'function'
          ? w.SSHBossCore.androidDesktopViewerUri(kind, endpoint, !!data.tunneled)
          : null;
        if (!uri) {
          toast(data.tunneled
            ? t('Android viewer apps cannot use this SSH jump tunnel. Connect directly to the desktop host.')
            : t('The remote desktop target cannot be opened by an Android viewer.'), true);
          return;
        }
        if (data.tunneled && w.SSHBossCore && typeof w.SSHBossCore.ForegroundTransferBridge === 'function') {
          try {
            if (!androidDesktopTunnelKeepalive) {
              androidDesktopTunnelKeepalive = new w.SSHBossCore.ForegroundTransferBridge();
            }
            if (typeof androidDesktopTunnelKeepalive.start === 'function') {
              await androidDesktopTunnelKeepalive.start(t('Remote desktop'), 1);
            }
          } catch (_) { /* ignore */ }
        }
        const opened = w.SSHBossCore && typeof w.SSHBossCore.openExternalUri === 'function'
          ? await w.SSHBossCore.openExternalUri(uri)
          : false;
        if (!opened) {
          if (androidDesktopTunnelKeepalive && typeof androidDesktopTunnelKeepalive.stop === 'function') {
            try { await androidDesktopTunnelKeepalive.stop(); } catch (_) { /* ignore */ }
            androidDesktopTunnelKeepalive = null;
          }
          toast(t('No Android viewer app can open this {kind} connection.', { kind: kind.toUpperCase() }), true);
          return;
        }
        closeModal('remoteDesktopModal');
        return;
      }
      // The service reports a written ticket as `file` (with the body alongside
      // it). Reading only `ticket` — a key no launch answer has ever set — made a
      // written `.rdp` look like a launched window.
      if (data.ticket || data.file) {
        if (data.file_content) {
          triggerDesktopTicketDownload(data.file_content, data.file_extension, data.target || host || kind);
        }
        toast(t('Headless ticket written: {path}', { path: data.ticket || data.file }));
      } else if (data.url || data.gateway) {
        // A gateway address is text to read, never a destination to load: the
        // packaged WebView stays on the application document, and `window.open`
        // would hand a launch answer (or anything that can shape one) a way to
        // put remote content in the window that holds the vault and the IPC.
        toast(t(String(data.gateway || data.url)));
      } else {
        toast(t('Desktop launched'));
      }
      closeModal('remoteDesktopModal');
    } catch (e) {
      toast(t('Cannot launch desktop: {error}', { error: String(e) }), true);
    }
  }

  /** A separate opt-in; Open desktop continues to use the external viewer. */
  function openBuiltinRdp(): void {
    if (rdpViewerRun) { toast(t('Close the current RDP viewer first.'), true); return; }
    if (($('remoteDesktopKind')?.value || '') !== 'rdp') return;
    const tab = Number($('remoteDesktopTab')?.value);
    const selected = (state.tabs || []).find(item => Number(item.id) === tab);
    const host = ($('remoteDesktopHost')?.value || selected?.session?.host || '').trim();
    const rawPort = $('remoteDesktopPort')?.value || '3389';
    const port = Number(rawPort);
    if (!Number.isSafeInteger(tab) || tab < 1 || !selected || !host || !/^[0-9]+$/.test(rawPort) || !Number.isInteger(port) || port < 1 || port > 65535) {
      toast(t('Choose a session and a valid RDP host and port.'), true); return;
    }
    if (!getWin().SSHBossCore?.RdpServiceViewer || !getDoc().getElementById('rdpSurface')) {
      toast(t('The built-in RDP viewer is unavailable.'), true); return;
    }
    rdpViewerRun = { tab, host, port, viaSsh: !!$('remoteDesktopTunnel')?.checked, viewer: null };
    for (const id of ['rdpUsername', 'rdpPassword', 'rdpDomain', 'rdpCaPem']) { const field = $(id); if (field) field.value = ''; }
    const target = $('rdpViewerTarget');
    if (target) target.textContent = `${host}:${port}` + (rdpViewerRun.viaSsh ? ' · SSH' : ' · Direct');
    const form = $('rdpLoginFields'); if (form) form.hidden = false;
    const surface = $('rdpSurface'); if (surface) surface.innerHTML = '';
    const status = $('rdpViewerStatus'); if (status) status.textContent = t('Enter RDP credentials.');
    const connect = $('rdpConnectBtn'); if (connect) connect.hidden = false;
    closeModal('remoteDesktopModal');
    openModal('rdpViewerModal');
  }

  function closeBuiltinRdp(): void {
    const run = rdpViewerRun;
    rdpViewerRun = null;
    const password = $('rdpPassword'); if (password) password.value = '';
    const ca = $('rdpCaPem'); if (ca) ca.value = '';
    run?.viewer?.close();
    closeModal('rdpViewerModal');
  }

  async function connectBuiltinRdp(): Promise<void> {
    const run = rdpViewerRun;
    if (!run || run.viewer) return;
    const username = ($('rdpUsername')?.value || '').trim();
    const passwordField = $('rdpPassword');
    const password = passwordField?.value || '';
    const domain = ($('rdpDomain')?.value || '').trim();
    const caPem = ($('rdpCaPem')?.value || '').trim();
    if (!username || !password) { toast(t('Enter an RDP username and password.'), true); return; }
    const surface = getDoc().getElementById('rdpSurface');
    const Viewer = getWin().SSHBossCore?.RdpServiceViewer;
    if (!surface || !Viewer) { closeBuiltinRdp(); toast(t('The built-in RDP viewer is unavailable.'), true); return; }
    try {
      const viewer = new Viewer(surface, { get: path => apiGet(path), post: (path, body) => apiPost(path, body) }, run.tab, error => {
        if (rdpViewerRun !== run) return;
        closeBuiltinRdp();
        toast(errorMessage(error.message, t('The RDP viewer session ended.')), true);
      }, () => {
        if (rdpViewerRun !== run) return;
        const status = $('rdpViewerStatus'); if (status) status.textContent = t('RDP desktop');
      });
      run.viewer = viewer;
      if (passwordField) passwordField.value = '';
      const form = $('rdpLoginFields'); if (form) form.hidden = true;
      const connect = $('rdpConnectBtn'); if (connect) connect.hidden = true;
      const status = $('rdpViewerStatus'); if (status) status.textContent = t('Connecting to RDP…');
      await viewer.open({ tab: run.tab, host: run.host, port: run.port, username, password, domain: domain || undefined,
        width: 1024, height: 768, via_ssh: run.viaSsh, ca_pem: caPem || undefined });
      if (rdpViewerRun === run && status && status.textContent === t('Connecting to RDP…')) status.textContent = t('Connected. Waiting for the remote desktop…');
    } catch (error) {
      if (rdpViewerRun !== run) return;
      closeBuiltinRdp();
      toast(errorMessage(error instanceof Error ? error.message : '', t('Could not open the RDP viewer.')), true);
    }
  }

  function stopX2GoResize(run: X2GoViewerRun): void {
    run.resizeObserver?.disconnect();
    run.resizeObserver = null;
    if (run.resizeTimer) clearTimeout(run.resizeTimer);
    run.resizeTimer = null;
    run.removeResizeListener?.();
    run.removeResizeListener = null;
  }

  function closeX2GoViewer(failed?: boolean): void {
    const run = x2goViewerRun;
    if (!run) { closeModal('x2goViewerModal'); return; }
    run.cancelled = true;
    stopX2GoResize(run);
    run.failed = failed === true;
    if (run.timer) clearTimeout(run.timer);
    if (run.viewer) run.viewer.close();
    closeModal('x2goViewerModal');
  }

  async function suspendX2GoViewer(): Promise<void> {
    const run = x2goViewerRun;
    if (!run || !run.opened) return;
    run.cancelled = true;
    stopX2GoResize(run);
    run.closeSent = true;
    if (run.timer) clearTimeout(run.timer);
    if (run.viewer) run.viewer.close();
    try {
      const res = await apiPost<{ success?: boolean; error?: unknown }>('/api/x2go/suspend', {
        tab: run.tab,
        generation: run.generation,
      });
      if (!res || !res.success) {
        toast(errorMessage(res && res.error, t('Cannot suspend the X2Go session.')), true);
      } else {
        toast(t('Suspended X2Go session.'));
      }
    } finally {
      if (x2goViewerRun === run) x2goViewerRun = null;
      closeModal('x2goViewerModal');
    }
  }

  function fitX2GoViewer(force = true): void {
    const run = x2goViewerRun;
    const surface = $('x2goSurface');
    if (!run || !run.opened || run.cancelled || !run.viewer?.resize || !surface ||
        !surface.clientWidth || !surface.clientHeight) return;
    const width = Math.max(320, Math.min(4096, Math.floor(surface.clientWidth)));
    const height = Math.max(240, Math.min(4096, Math.floor(surface.clientHeight)));
    if (!force && width === run.width && height === run.height) return;
    run.width = width;
    run.height = height;
    void Promise.resolve(run.viewer.resize(width, height)).catch(() => {
      if (!run.cancelled) closeX2GoViewer(true);
    });
  }

  function watchX2GoResize(run: X2GoViewerRun): void {
    const surface = getDoc().getElementById('x2goSurface');
    if (!surface) return;
    const schedule = () => {
      if (run.cancelled) return;
      if (run.resizeTimer) clearTimeout(run.resizeTimer);
      run.resizeTimer = setTimeout(() => {
        run.resizeTimer = null;
        if (x2goViewerRun === run) fitX2GoViewer(false);
      }, 150);
    };
    const win = getWin();
    const Observer = (win as Window & { ResizeObserver?: typeof ResizeObserver }).ResizeObserver;
    if (Observer) {
      const observer = new Observer(schedule);
      run.resizeObserver = observer;
      observer.observe(surface);
    } else {
      win.addEventListener('resize', schedule);
      run.removeResizeListener = () => win.removeEventListener('resize', schedule);
    }
    schedule();
  }

  async function receiveX2GoClipboard(text: string): Promise<void> {
    const w = getWin();
    try {
      if (w.SSHBossCore && typeof w.SSHBossCore.writeNativeClipboardText === 'function' &&
          await w.SSHBossCore.writeNativeClipboardText(text, w)) return;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
      }
    } catch (_) { /* Clipboard permissions can be unavailable in a WebView. */ }
  }

  async function sendX2GoClipboard(selection = 0): Promise<void> {
    if (selection !== 0 && selection !== 1) return;
    const run = x2goViewerRun;
    if (!run || !run.opened || !run.allowClipboard) return;
    const w = getWin();
    let text: string | null = null;
    try {
      if (w.SSHBossCore && typeof w.SSHBossCore.readNativeClipboardText === 'function') {
        text = await w.SSHBossCore.readNativeClipboardText(w);
      }
    } catch (_) {
      text = null;
    }
    if (text === null) {
      if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function') {
        toast(t('Clipboard access is unavailable in this window.'), true);
        return;
      }
      try {
        text = await navigator.clipboard.readText();
      } catch (_) {
        toast(t('Clipboard access is unavailable in this window.'), true);
        return;
      }
    }
    const res = await apiPost<{ success?: boolean; error?: unknown }>('/api/x2go/clipboard', {
      tab: run.tab,
      generation: run.generation,
      selection,
      text: text || '',
    });
    if (!res || !res.success) {
      toast(errorMessage(res && res.error, t('Cannot send clipboard to X2Go.')), true);
    } else {
      toast(t('Clipboard sent to X2Go.'));
    }
  }

  async function openX2GoViewer(selectedTab: number, host: string, port: number): Promise<void> {
    const previous = remoteDesktopState.lastCheck;
    if (!previous || previous.tabId !== selectedTab || previous.kind !== 'x2go' ||
        previous.host !== host || previous.port !== port || !previous.data ||
        !previous.data.success || !previous.data.available || !previous.data.via_ssh ||
        !['XFCE', 'MATE', 'LXDE'].includes(previous.data.desktop || '')) {
      toast(t('Check the X2Go server and desktop before opening it.'), true);
      return;
    }
    const w = getWin();
    if (!w.SSHBossCore || !w.SSHBossCore.KDriveViewerSession ||
        typeof w.createImageBitmap !== 'function') {
      toast(t('This window cannot decode X2Go desktop images.'), true);
      return;
    }
    if (x2goViewerRun) { toast(t('Close the current X2Go desktop first.'), true); return; }
    const width = 1024;
    const height = 768;
    const resumeSessionId = $('x2goSessionSelect')?.value || '';
    const allowClipboard = !!$('x2goClipboardOptIn')?.checked;
    const run: X2GoViewerRun = {
      tab: selectedTab,
      opened: false,
      cancelled: false,
      closeSent: false,
      timer: null,
      viewer: null,
      writes: Promise.resolve(),
      allowClipboard,
      resizeObserver: null,
      resizeTimer: null,
      removeResizeListener: null,
      width,
      height,
    };
    x2goViewerRun = run;
    closeModal('remoteDesktopModal');
    const surfaceEl = $('x2goSurface');
    const statusEl = $('x2goViewerStatus');
    const sendBtn = $('x2goClipboardSendBtn');
    if (surfaceEl) surfaceEl.innerHTML = '';
    if (statusEl) statusEl.textContent = t('Starting X2Go…');
    if (sendBtn) sendBtn.style.display = allowClipboard ? 'inline-block' : 'none';
    openModal('x2goViewerModal');
    const closeRemote = (failed?: boolean) => {
      if (run.opened && !run.closeSent) {
        run.closeSent = true;
        // Preserve an existing desktop after local decode/transport failure or
        // a cancelled startup. A deliberate close still terminates it.
        const endpoint = run.resumed && (failed || run.failed) ? '/api/x2go/suspend' : '/api/x2go/close';
        void apiPost<{ success?: boolean; error?: unknown }>(endpoint, { tab: run.tab, generation: run.generation })
          .then(result => {
            if (!result || !result.success) toast(errorMessage(result && result.error, t('X2Go cleanup could not be confirmed.')), true);
          })
          .catch(() => toast(t('X2Go cleanup could not be confirmed.'), true))
          .finally(() => {
            if (x2goViewerRun === run) x2goViewerRun = null;
          });
      }
    };
    const postInput = (payload: Record<string, unknown>) => {
      const next = run.writes.then(async () => {
        if (run.cancelled) throw new Error('X2Go viewer closed.');
        const result = await apiPost<{ success?: boolean }>('/api/x2go/input', Object.assign({ tab: run.tab, generation: run.generation }, payload));
        if (!result || !result.success) throw new Error('X2Go input failed.');
      });
      run.writes = next.catch(() => { /* swallow chain break */ });
      return next;
    };
    try {
      run.viewer = new w.SSHBossCore.KDriveViewerSession(surfaceEl, {
        sendInput: event => postInput({ event }),
        resize: (rw, rh) => postInput({ geometry: { width: rw, height: rh } }),
        close: closeRemote,
        requestMainImage: () => postInput({ geometry: { width: run.width, height: run.height } }),
      }, {
        onSelection: allowClipboard ? text => { void receiveX2GoClipboard(text); } : undefined,
        onSelectionDemand: allowClipboard ? selection => { void sendX2GoClipboard(selection); } : undefined,
        onError: () => {
          if (!run.cancelled) {
            toast(t('The X2Go viewer session ended.'), true);
            closeX2GoViewer(true);
          }
        },
      });
      const openPayload: Record<string, unknown> = {
        tab: selectedTab,
        desktop: previous.data.desktop,
        width,
        height,
        allow_clipboard: allowClipboard,
      };
      if (resumeSessionId) openPayload.resume_session_id = resumeSessionId;
      const opened = await apiPost<{
        success?: boolean;
        error?: string;
        generation?: string;
        resumed?: boolean;
      }>('/api/x2go/open', openPayload);
      if (opened && opened.success && typeof opened.generation === 'string' && /^[1-9][0-9]*$/.test(opened.generation)) {
        run.opened = true;
        run.generation = opened.generation;
        run.resumed = opened.resumed === true;
      }
      if (run.cancelled) {
        if (run.opened) closeRemote(true);
        else if (x2goViewerRun === run) x2goViewerRun = null;
        return;
      }
      if (!run.opened) throw new Error((opened && opened.error) || 'Could not open X2Go.');
      watchX2GoResize(run);
      if (statusEl) statusEl.textContent = t('Waiting for the remote desktop…');
      const poll = async (): Promise<void> => {
        if (run.cancelled) return;
        try {
          const reply = await apiGet<{
            success?: boolean;
            error?: string;
            message?: {
              type?: string;
              frame?: { cacheId?: number; x?: number; y?: number };
            };
          }>('/api/x2go/poll?tab=' + encodeURIComponent(run.tab) + '&generation=' + encodeURIComponent(run.generation || ''));
          if (run.cancelled) return;
          if (!reply || !reply.success) throw new Error((reply && reply.error) || 'X2Go connection ended.');
          if (reply.message && run.viewer) {
            const message = reply.message;
            await run.viewer.receiveIpc(message);
            if (run.cancelled) return;
            if (message.type === 'frame') {
              const f = message.frame;
              if (f && f.cacheId === 0 && f.x === -1 && f.y === -1 && statusEl) {
                statusEl.textContent = t('X2Go desktop');
              }
            }
          }
          // Drain queued frames promptly, but back off when the channel is idle.
          if (!run.cancelled) run.timer = setTimeout(() => { void poll(); }, reply.message ? 0 : 100);
        } catch (error) {
          if (!run.cancelled) {
            toast(errorMessage(String(error), t('The X2Go viewer session ended.')), true);
            closeX2GoViewer(true);
          }
        }
      };
      void poll();
    } catch (error) {
      if (!run.cancelled) {
        toast(errorMessage(String(error), t('Could not open X2Go.')), true);
        closeX2GoViewer();
      }
      if (!run.opened && x2goViewerRun === run) x2goViewerRun = null;
    }
  }

  async function installRemoteDesktop(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    const previous = remoteDesktopState.lastCheck;
    if (!previous || !previous.data || !previous.data.success || !previous.data.via_ssh ||
        !previous.data.can_install || previous.tabId !== selectedTab || previous.kind !== kind ||
        previous.host !== ($('remoteDesktopHost')?.value || '') ||
        previous.port !== (parseInt($('remoteDesktopPort')?.value || '', 10) || 0)) {
      return;
    }
    const desktopMissing = kind === 'x2go' && previous.data.desktop_checked === true && !previous.data.desktop;
    if (previous.data.available && !desktopMissing) return;
    const scripts: string[] = [];
    if (!previous.data.available && previous.data.install_script) scripts.push(normalizeScriptText(previous.data.install_script));
    const xfceWanted = desktopMissing && (!!previous.data.available || !!$('remoteDesktopXfce')?.checked);
    if (xfceWanted && previous.data.xfce_install_script) scripts.push(normalizeScriptText(previous.data.xfce_install_script));
    // Never start an installer without showing the exact scripts selected for
    // this target. Reopen the preview if it was collapsed before Install.
    if (!scripts.length || (!previous.data.available && !previous.data.install_script) ||
        (xfceWanted && !previous.data.xfce_install_script)) {
      return;
    }
    const detailsEl = $('remoteDesktopScriptDetails');
    if (detailsEl && !detailsEl.open) {
      if (!getScriptEditorValue('remoteDesktopScript')) updateRemoteDesktopScript();
      detailsEl.open = true;
      updateRemoteDesktopScriptToolbarState();
      return;
    }
    const edited = getScriptEditorValue('remoteDesktopScript');
    const installStatusEl = $('remoteDesktopInstallStatus');
    const installBtn = $('remoteDesktopInstallBtn');
    if (!edited.trim() || edited.includes('\0')) {
      if (installStatusEl) installStatusEl.textContent = t('Installer script must not be empty.');
      return;
    }
    if (installStatusEl) installStatusEl.textContent = '';
    if (installBtn) installBtn.disabled = true;
    if (kind === 'x2go') {
      const command = edited === scripts.join('\n\n')
        ? scripts.map(script => "printf %s '" + utf8ToBase64(script) + "' | base64 -d | bash").join(' && ')
        : "printf %s '" + utf8ToBase64(edited) + "' | base64 -d | bash";
      closeModal('remoteDesktopModal');
      const opened = await openTerminal(selectedTab, false, command, { forceSsh: true });
      if (opened) toast(t('Follow the installer in the terminal, then check the server again.'));
      else {
        openModal('remoteDesktopModal');
        if (installBtn) installBtn.disabled = false;
      }
      return;
    }
    if (installStatusEl) installStatusEl.textContent = t('Installing…');
    try {
      const data = await apiPost<{ success?: boolean; error?: string }>('/api/desktop/install', {
        tab: selectedTab,
        kind,
        host: previous.host,
        script: edited,
      });
      if (installStatusEl) {
        installStatusEl.textContent = data && data.success
          ? t('Installed — checking again…')
          : ((data && data.error) || t('Install failed'));
      }
      if (data && data.success) await checkRemoteDesktop();
      else if (installBtn) installBtn.disabled = false;
    } catch (e) {
      if (installBtn) installBtn.disabled = false;
      if (installStatusEl) installStatusEl.textContent = t('Install failed: {error}', { error: String(e) });
    }
  }

  function copyRemoteDesktopScript(): void {
    const txt = getScriptEditorValue('remoteDesktopScript');
    if (!txt) { toast(t('No script to copy.'), true); return; }
    const fallbackCopy = (s: string) => {
      const d = getDoc();
      const ta = d.createElement('textarea');
      ta.value = s;
      d.body.appendChild(ta);
      ta.select();
      try {
        d.execCommand('copy');
        toast(t('Script copied.'));
      } catch (_) {
        toast(t('Copy failed — select the script manually.'), true);
      }
      d.body.removeChild(ta);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt)
        .then(() => toast(t('Script copied to clipboard.')))
        .catch(() => fallbackCopy(txt));
    } else {
      fallbackCopy(txt);
    }
  }

  return {
    isAndroidDesktopTunnelKeepaliveRunning,
    openRemoteDesktop,
    loadDesktopRecommendations,
    updateDesktopRecommendationHint,
    refreshActiveDesktopTunnels,
    triggerDesktopTicketDownload,
    downloadRemoteDesktopTicket,
    activeRemoteDesktopScriptInfo,
    updateRemoteDesktopScriptToolbarState,
    onRemoteDesktopScriptInput,
    loadRemoteDesktopScriptForEdit,
    saveCustomRemoteDesktopScript,
    resetCustomRemoteDesktopScript,
    remoteDesktopSelectionChanged,
    remoteDesktopKindChanged,
    updateRemoteDesktopScript,
    checkRemoteDesktop,
    closeRemoteDesktopTunnel,
    refreshX2GoSessions,
    terminateSelectedX2GoSession,
    launchRemoteDesktop,
    openBuiltinRdp,
    connectBuiltinRdp,
    closeBuiltinRdp,
    closeX2GoViewer,
    suspendX2GoViewer,
    fitX2GoViewer,
    receiveX2GoClipboard,
    sendX2GoClipboard,
    openX2GoViewer,
    installRemoteDesktop,
    copyRemoteDesktopScript,
  };
}

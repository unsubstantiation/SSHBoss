/**
 * Remote desktop (RDP/X2Go) probe, custom installer scripts,
 * SSH desktop tunnels and the RDP and KDrive/X2Go viewer controllers.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import { isAndroidHost } from '../platform/capabilities.js';
import {
  base64ShellCommand,
  copyScriptToClipboard,
  applyInstallerScriptToolbar,
  installerScriptToolbarState,
  requestInstallerScriptSave,
} from '../platform/installer-script.js';
import { copyTextThroughCore } from '../platform/clipboard.js';
import { DESKTOP_MAX_PIXELS } from '../platform/frame-limits.js';
import { actionHandler, delegateEvent } from '../platform/delegated-events.js';
import {
  hostConfirm,
  hostDocument,
  hostWindow,
  type ConfirmDialog,
} from '../platform/host-deps.js';
import { makeToastError } from '../platform/host-deps.js';
import type { DesktopCheckResponse } from '../types/api.js';

export interface RemoteDesktopOptionLike {
  value: string;
  hidden: boolean;
  disabled: boolean;
  dataset?: { backend?: string };
}

export interface RemoteDesktopElementLike {
  value: string;
  checked: boolean;
  disabled: boolean;
  hidden: boolean;
  open?: boolean;
  textContent: string | null;
  innerHTML: string;
  placeholder?: string;
  clientWidth?: number;
  clientHeight?: number;
  style: { display: string };
  options: ArrayLike<RemoteDesktopOptionLike>;
  selectedOptions: ArrayLike<RemoteDesktopOptionLike>;
  appendChild(child: Node): Node;
}

/** The saved-site fields the RDP viewer reads for stored-password reuse. */
export interface RemoteDesktopSiteLike {
  name?: string;
  protocol?: string;
  host?: string;
  port?: number | string;
  username?: string;
  has_password?: boolean;
  has_unreadable_credential?: boolean;
}

export interface RemoteDesktopTabLike {
  id: number | string;
  name?: string;
  connected?: boolean;
  site?: string | null;
  session?: {
    protocol?: string;
    host?: string;
    port?: number | string;
    username?: string;
    has_password?: boolean;
    rdp_domain?: string;
    rdp_security?: string;
    rdp_app?: string;
    rdp_width?: number | string;
    rdp_height?: number | string;
    rdp_color_depth?: number | string;
    rdp_fullscreen?: unknown;
    rdp_compression?: unknown;
    x2go_session_type?: string;
    x2go_command?: string;
    x2go_link?: string;
    x2go_pack?: string;
    tunnel?: boolean;
  };
}

export interface RemoteDesktopCoreGlobals {
  RdpServiceViewer?: new (
    surface: HTMLElement,
    api: { get(path: string): Promise<unknown>; post(path: string, body: Record<string, unknown>): Promise<unknown> },
    tab: number,
    onError?: (error: Error) => void,
    onFrame?: () => void,
    options?: { canvasAriaLabel?: string; inputAriaLabel?: string },
    onWarning?: (message: string) => void,
  ) => {
    open(options: { tab: number; host: string; port: number; username: string; password: string; domain?: string; width: number; height: number; via_ssh: boolean; tls_only?: boolean; ca_pem?: string; color_depth?: number; compression?: boolean; fullscreen?: boolean; save_password?: boolean }): Promise<{ passwordSaved?: boolean; passwordSaveError?: string | null }>;
    close(): void;
    readonly supportsKeyboard: boolean;
    showKeyboard(): void;
    setTouchScrollMode(enabled: boolean): void;
    setTouchRightClickMode(enabled: boolean): void;
  };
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
      ariaLabel?: string;
      inputAriaLabel?: string;
    },
  ) => {
    close(): void;
    resize?(w: number, h: number): Promise<void> | void;
    receiveIpc(message: unknown): Promise<void>;
    readonly supportsKeyboard: boolean;
    showKeyboard(): void;
    setTouchScrollMode(enabled: boolean): void;
    setTouchRightClickMode(enabled: boolean): void;
  };
  NxViewerSession?: new (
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
      ariaLabel?: string;
      inputAriaLabel?: string;
    },
  ) => {
    close(): void;
    resize?(w: number, h: number): Promise<void> | void;
    receiveIpc(message: unknown): Promise<void>;
    readonly supportsKeyboard: boolean;
    showKeyboard(): void;
    setTouchScrollMode(enabled: boolean): void;
    setTouchRightClickMode(enabled: boolean): void;
  };
}

export interface RemoteDesktopDeps {
  $(id: string): RemoteDesktopElementLike | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: { tabs?: RemoteDesktopTabLike[]; activeTab?: number | string | null; sessions?: RemoteDesktopSiteLike[] };
  hostCaps(): { platform?: string; desktopLaunchers?: boolean; nx3?: boolean; nxViewer?: boolean } | null | undefined;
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
  confirmDialog?: ConfirmDialog;
}

/** Delegate host and port input changes to the shared Remote Desktop controller. */
export function bindRemoteDesktopSelectionInputs(
  root: Document,
  onSelectionChanged: () => void,
): () => void {
  return delegateEvent(root, 'input', '[data-remote-desktop-selection-input]', () => onSelectionChanged());
}

export type RemoteDesktopChangeAction = 'selection' | 'kind' | 'backend' | 'xfce';

/** Bind Remote Desktop select/checkbox changes through typed callbacks. */
export function bindRemoteDesktopChangeActions(
  root: Document,
  handlers: Readonly<Record<RemoteDesktopChangeAction, () => void>>,
): () => void {
  return delegateEvent(root, 'change', '[data-remote-desktop-change]', trigger => {
    actionHandler(trigger, 'data-remote-desktop-change', handlers)?.();
  });
}

/**
 * A desktop-check reply with every field optional: live probes, cached
 * results and test fixtures all carry partial data. The field set is the
 * shared `DesktopCheckResponse`, so the controller and the wire type cannot
 * drift apart.
 */
type DesktopCheckData = Partial<DesktopCheckResponse>;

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
    readonly supportsKeyboard: boolean;
    showKeyboard(): void;
    setTouchScrollMode(enabled: boolean): void;
    setTouchRightClickMode(enabled: boolean): void;
  } | null;
  writes: Promise<void>;
  allowClipboard: boolean;
  backend: string;
  resizeObserver: ResizeObserver | null;
  resizeTimer: ReturnType<typeof setTimeout> | null;
  removeResizeListener: (() => void) | null;
  width: number;
  height: number;
  touchScrollMode: boolean;
  touchRightClickMode: boolean;
}

export function createRemoteDesktopController(deps: RemoteDesktopDeps) {
  const {
    $, t, state, hostCaps, setScriptEditorValue, getScriptEditorValue,
    normalizeScriptText, utf8ToBase64, openTerminal, openModal, closeModal,
    toast, errorMessage, apiGet, apiPost,
  } = deps;
  const toastError = makeToastError(toast, errorMessage);
  const getWin = (): Window & { SSHBossCore?: RemoteDesktopCoreGlobals } =>
    hostWindow<Window & { SSHBossCore?: RemoteDesktopCoreGlobals }>(deps.win);
  const getDoc = (): Document => hostDocument(deps.doc);
  const askConfirm = hostConfirm(deps.confirmDialog);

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

  let x2goViewerRun: X2GoViewerRun | null = null;
  let rdpTouchScrollMode = false;
  let rdpTouchRightClickMode = false;
  let rdpViewerRun: { tab: number; host: string; port: number; viaSsh: boolean; colorDepth?: number; compression?: boolean; fullscreen?: boolean; siteName?: string; siteUsername?: string; storedPassword?: boolean; viewer: { close(): void; readonly supportsKeyboard: boolean; showKeyboard(): void; setTouchScrollMode(enabled: boolean): void; setTouchRightClickMode(enabled: boolean): void } | null } | null = null;

  function openRemoteDesktop(requestedTab: number | string | null = null): void {
    const d = getDoc();
    const caps = hostCaps();
    // X2Go uses our built-in viewer, not an external Android viewer app.
    const androidDesktopOptions = ['rdp', 'x2go'];
    const kindSelect = $('remoteDesktopKind');
    if (kindSelect) {
      for (const option of Array.from(kindSelect.options)) {
        const unavailable = isAndroidHost(caps) && !androidDesktopOptions.includes(option.value);
        option.hidden = !!unavailable;
        option.disabled = !!unavailable;
      }
      if (kindSelect.selectedOptions[0]?.disabled) kindSelect.value = 'rdp';
    }
    const backendSelect = $('x2goBackendSelect');
    if (backendSelect) {
      for (const option of Array.from(backendSelect.options)) {
        if (option.value === 'nx') {
          const unavailable = !caps?.nx3;
          option.hidden = !!unavailable;
          option.disabled = !!unavailable;
        }
      }
      if (backendSelect.selectedOptions[0]?.disabled) backendSelect.value = 'kdrive';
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
    const tunnel = $('remoteDesktopTunnel');
    if (tunnel) {
      const required = selectedProto === 'rdp' && selected?.session?.tunnel === true;
      tunnel.checked = required;
      tunnel.disabled = required;
    }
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
    const toolbar = installerScriptToolbarState(current, info, t);
    applyInstallerScriptToolbar(toolbar, $, {
      state: 'remoteDesktopScriptState', save: 'remoteDesktopSaveScriptBtn', reset: 'remoteDesktopResetScriptBtn',
    });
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
        toastError(data && data.error, t('Cannot load the installer script.'));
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
    const saved = await requestInstallerScriptSave(script, () => apiPost<{
      success?: boolean;
      error?: unknown;
      install_script?: string;
      default_install_script?: string;
      is_custom?: boolean;
    }>('/api/desktop/install-script', { kind: info.target, script }), { t, errorMessage, toast });
    if (!saved) return false;
    const { data, script: resolved } = saved;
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
  }

  function remoteDesktopSelectionChanged(): void {
    const sel = $('remoteDesktopTab');
    const nextTabVal = sel ? (sel.value || '') : '';
    if (nextTabVal !== remoteDesktopState.selectedTab) {
      remoteDesktopState.selectedTab = nextTabVal;
      const tab = (state.tabs || []).find(item => String(item.id) === nextTabVal);
      const proto = tabProtocol(tab);
      const tunnel = $('remoteDesktopTunnel');
      if (tunnel) {
        const required = proto === 'rdp' && tab?.session?.tunnel === true;
        tunnel.checked = required;
        tunnel.disabled = required;
      }
      const kindSelect = $('remoteDesktopKind');
      if (kindSelect && (proto === 'rdp' || proto === 'x2go')) {
        const candidateOption = Array.from(kindSelect.options).find(o => o.value === proto);
        if (candidateOption && !candidateOption.disabled) kindSelect.value = proto;
      }
      const kind = kindSelect?.value || 'rdp';
      resetX2GoSessionPicker();
      syncRemoteDesktopControls(kind, tab);
      resetRemoteDesktopCheckState();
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

  function remoteDesktopBackendChanged(): void {
    resetRemoteDesktopCheckState();
    const tabVal = $('remoteDesktopTab')?.value || '';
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
    const x2goBackend = $('x2goBackendSelect')?.value === 'nx' ? 'nx' : 'kdrive';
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
        x2go_backend: kind === 'x2go' ? x2goBackend : undefined,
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
            ? (x2goBackend === 'nx'
              ? t('NX components and {desktop} desktop detected. The desktop opens in an nxproxy window on this computer.', { desktop: data.desktop })
              : t('KDrive components and {desktop} desktop detected. The built-in viewer is experimental.', { desktop: data.desktop }))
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
        if (statusEl) statusEl.textContent = data && data.reason ? t(data.reason) : t('Not available on the server.');
        if (titleEl) titleEl.textContent = t('Not available');
        const reason = (data && (data.reason || data.error)) || t('Not available on the server.');
        const canInstall = !!(data && data.success && data.checked && data.via_ssh && data.can_install && data.install_script);
        if (installBtn) installBtn.disabled = !canInstall;
        if (bodyEl) {
          bodyEl.textContent = t(reason) + (canInstall && kind === 'x2go'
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
      sessions?: Array<{ session_id: string; display: string | number; status: string; backend?: string }>;
    }>('/api/x2go/sessions', { tab: selectedTab });
    if (!res || !res.success || !Array.isArray(res.sessions)) return;
    for (const sess of res.sessions) {
      const opt = d.createElement('option');
      opt.value = sess.session_id;
      opt.dataset.backend = sess.backend || '';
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
      toastError(res && res.error, t('Cannot terminate the X2Go session.'));
      return;
    }
    toast(t('Terminated X2Go session {session}.', { session: sessionId }));
    await refreshX2GoSessions();
  }

  async function launchRemoteDesktop(): Promise<void> {
    const selectedTab = parseInt($('remoteDesktopTab')?.value || '', 10);
    const kind = $('remoteDesktopKind')?.value || 'rdp';
    if (!selectedTab) { toast(t('No SSH session selected.'), true); return; }
    if (kind === 'rdp') { openBuiltinRdp(); return; }
    if (kind === 'x2go') {
      await openX2GoViewer(selectedTab, $('remoteDesktopHost')?.value || '', parseInt($('remoteDesktopPort')?.value || '', 10) || 0);
    }
  }

  function openBuiltinRdp(): void {
    if (rdpViewerRun) { toast(t('Close the current RDP viewer first.'), true); return; }
    if (($('remoteDesktopKind')?.value || '') !== 'rdp') return;
    const tab = Number($('remoteDesktopTab')?.value);
    const selected = (state.tabs || []).find(item => Number(item.id) === tab);
    const host = ($('remoteDesktopHost')?.value || selected?.session?.host || '').trim();
    const rawPort = $('remoteDesktopPort')?.value || '3389';
    const port = Number(rawPort);
    if (!Number.isSafeInteger(tab) || tab < 1 || !selected || !host || !/^[0-9]+$/.test(rawPort) || !Number.isInteger(port)) {
      toast(t('Choose a session and a valid RDP host and port.'), true); return;
    }
    if (!getWin().SSHBossCore?.RdpServiceViewer || !getDoc().getElementById('rdpSurface')) {
      toast(t('The built-in RDP viewer is unavailable.'), true); return;
    }
    rdpViewerRun = { tab, host, port, viaSsh: !!$('remoteDesktopTunnel')?.checked, viewer: null };
    for (const id of ['rdpUsername', 'rdpPassword', 'rdpDomain', 'rdpCaPem']) { const field = $(id); if (field) field.value = ''; }
    const tlsOnly = $('rdpTlsOnly'); if (tlsOnly) tlsOnly.checked = false;
    const savePassword = $('rdpSavePassword'); if (savePassword) savePassword.checked = false;
    const width = $('rdpWidth'); if (width) width.value = '1024';
    const height = $('rdpHeight'); if (height) height.value = '768';
    // Saved identity and display settings belong only to the exact RDP target,
    // not an SSH tab or a host/port the user has overridden.
    const saved = selected.session;
    const savedPort = Number(saved?.port || 3389);
    if (saved?.protocol?.toLowerCase() === 'rdp' && saved.host?.trim().toLowerCase() === host.toLowerCase() && savedPort === port) {
      const username = $('rdpUsername'); if (username && typeof saved.username === 'string') username.value = saved.username;
      const domain = $('rdpDomain'); if (domain && typeof saved.rdp_domain === 'string') domain.value = saved.rdp_domain;
      // A site saved with TLS security pre-selects TLS-only mode. The viewer
      // never falls back to it automatically after an NLA failure. Standard
      // RDP security (`rdp`) connects unencrypted and warns at connect time.
      // External (RDSTLS, `ext`) security also runs over TLS, so it
      // pre-selects the same box; the service refuses an ext attempt made
      // with the box unchecked, rather than falling back to plain TLS.
      if (tlsOnly && typeof saved.rdp_security === 'string') {
        const security = saved.rdp_security.toLowerCase();
        tlsOnly.checked = security === 'tls' || security === 'ext';
      }
      const savedWidth = String(saved.rdp_width || '1024');
      const savedHeight = String(saved.rdp_height || '768');
      const w = Number(savedWidth), h = Number(savedHeight);
      if (/^[0-9]+$/.test(savedWidth) && /^[0-9]+$/.test(savedHeight) &&
          Number.isSafeInteger(w) && Number.isSafeInteger(h) && w >= 1 && h >= 1 && w <= 8192 && h <= 8192 && w * h <= DESKTOP_MAX_PIXELS) {
        if (width) width.value = savedWidth;
        if (height) height.value = savedHeight;
      }
      const savedColorDepth = Number(saved.rdp_color_depth);
      if ([8, 15, 16, 24, 32].includes(savedColorDepth)) rdpViewerRun.colorDepth = savedColorDepth;
      const savedTruthy = (value: unknown): boolean => value === true || value === 1 || value === '1' || value === 'true';
      if (savedTruthy(saved.rdp_compression)) rdpViewerRun.compression = true;
      if (savedTruthy(saved.rdp_fullscreen)) rdpViewerRun.fullscreen = true;
    }
    // The stored RDP password belongs to the saved site at this exact target
    // and user name. Only such a connection can reuse it or store a new one.
    const siteName = typeof selected.site === 'string' ? selected.site.trim() : '';
    const siteRecord = siteName ? (state.sessions || []).find(site => site.name === siteName) : undefined;
    const savedPasswordSite = !!selected.site
      && !!saved
      && saved.protocol?.toLowerCase() === 'rdp'
      && saved.host?.trim().toLowerCase() === host.toLowerCase()
      && Number(saved.port || 3389) === port
      && !!siteRecord
      && String(siteRecord.protocol || '').toLowerCase() === 'rdp'
      && String(siteRecord.host || '').trim().toLowerCase() === host.toLowerCase()
      && Number(siteRecord.port || 3389) === port
      && (siteRecord.username || '') === (saved.username || '');
    if (savedPasswordSite && siteRecord) {
      rdpViewerRun.siteName = siteName;
      rdpViewerRun.siteUsername = String(siteRecord.username || '');
      rdpViewerRun.storedPassword = siteRecord.has_password === true && siteRecord.has_unreadable_credential !== true;
      const savesPassword = $('rdpSavePassword');
      if (savesPassword) savesPassword.checked = !!rdpViewerRun.storedPassword;
    }
    const savedPasswordUnreadable = savedPasswordSite && siteRecord?.has_unreadable_credential === true;
    const passwordInput = $('rdpPassword');
    if (passwordInput) {
      passwordInput.placeholder = !savedPasswordSite ? ''
        : savedPasswordUnreadable ? t('(unreadable stored secret - enter a new one)')
          : rdpViewerRun.storedPassword ? t('(stored - leave empty to use the saved one)')
            : t('(not stored by default)');
    }
    const passwordHint = $('rdpPasswordHint');
    if (passwordHint) {
      passwordHint.textContent = !savedPasswordSite ? ''
        : savedPasswordUnreadable ? t('Stored credentials cannot be read with the current vault key; re-enter them to update.')
          : rdpViewerRun.storedPassword ? t('A password is stored for this site in the vault; leave the field empty to use it.')
            : t('Check the box to store the password you type for this site.');
    }
    const savePasswordRow = $('rdpSavePasswordRow');
    if (savePasswordRow) savePasswordRow.hidden = !savedPasswordSite;
    const target = $('rdpViewerTarget');
    if (target) target.textContent = `${host}:${port}` + (rdpViewerRun.viaSsh ? ' · SSH' : ' · ' + t('Direct'));
    const form = $('rdpLoginFields'); if (form) form.hidden = false;
    const surface = $('rdpSurface'); if (surface) surface.innerHTML = '';
    const status = $('rdpViewerStatus'); if (status) status.textContent = t('Enter RDP credentials.');
    const connect = $('rdpConnectBtn'); if (connect) connect.hidden = false;
    const keyboard = $('rdpKeyboardBtn'); if (keyboard) keyboard.hidden = true;
    rdpTouchScrollMode = false;
    rdpTouchRightClickMode = false;
    const rightClick = getDoc().getElementById('rdpRightClickBtn');
    if (rightClick) { rightClick.hidden = true; rightClick.setAttribute('aria-pressed', 'false'); }
    const scroll = getDoc().getElementById('rdpScrollBtn');
    if (scroll) { scroll.hidden = true; scroll.setAttribute('aria-pressed', 'false'); }
    closeModal('remoteDesktopModal');
    openModal('rdpViewerModal');
  }

  function closeBuiltinRdp(): void {
    const run = rdpViewerRun;
    rdpViewerRun = null;
    const password = $('rdpPassword'); if (password) password.value = '';
    const ca = $('rdpCaPem'); if (ca) ca.value = '';
    run?.viewer?.close();
    if (getDoc().fullscreenElement) {
      const doc = getDoc() as unknown as { exitFullscreen?: () => Promise<void> };
      doc.exitFullscreen?.().catch(() => { /* leaving fullscreen is best-effort */ });
    }
    closeModal('rdpViewerModal');
  }

  function showRdpKeyboard(): void {
    rdpViewerRun?.viewer?.showKeyboard();
  }

  function toggleRdpScrollMode(): void {
    if (!rdpViewerRun?.viewer) return;
    rdpTouchScrollMode = !rdpTouchScrollMode;
    if (rdpTouchScrollMode && rdpTouchRightClickMode) {
      rdpTouchRightClickMode = false;
      rdpViewerRun.viewer.setTouchRightClickMode(false);
      getDoc().getElementById('rdpRightClickBtn')?.setAttribute('aria-pressed', 'false');
    }
    rdpViewerRun.viewer.setTouchScrollMode(rdpTouchScrollMode);
    getDoc().getElementById('rdpScrollBtn')?.setAttribute('aria-pressed', String(rdpTouchScrollMode));
  }

  function toggleRdpRightClickMode(): void {
    if (!rdpViewerRun?.viewer) return;
    rdpTouchRightClickMode = !rdpTouchRightClickMode;
    if (rdpTouchRightClickMode && rdpTouchScrollMode) {
      rdpTouchScrollMode = false;
      rdpViewerRun.viewer.setTouchScrollMode(false);
      getDoc().getElementById('rdpScrollBtn')?.setAttribute('aria-pressed', 'false');
    }
    rdpViewerRun.viewer.setTouchRightClickMode(rdpTouchRightClickMode);
    getDoc().getElementById('rdpRightClickBtn')?.setAttribute('aria-pressed', String(rdpTouchRightClickMode));
  }

  function showX2GoKeyboard(): void {
    x2goViewerRun?.viewer?.showKeyboard();
  }

  function toggleX2GoScrollMode(): void {
    const run = x2goViewerRun;
    if (!run?.viewer) return;
    run.touchScrollMode = !run.touchScrollMode;
    if (run.touchScrollMode && run.touchRightClickMode) {
      run.touchRightClickMode = false;
      run.viewer.setTouchRightClickMode(false);
      getDoc().getElementById('x2goRightClickBtn')?.setAttribute('aria-pressed', 'false');
    }
    run.viewer.setTouchScrollMode(run.touchScrollMode);
    getDoc().getElementById('x2goScrollBtn')?.setAttribute('aria-pressed', String(run.touchScrollMode));
  }

  function toggleX2GoRightClickMode(): void {
    const run = x2goViewerRun;
    if (!run?.viewer) return;
    run.touchRightClickMode = !run.touchRightClickMode;
    if (run.touchRightClickMode && run.touchScrollMode) {
      run.touchScrollMode = false;
      run.viewer.setTouchScrollMode(false);
      getDoc().getElementById('x2goScrollBtn')?.setAttribute('aria-pressed', 'false');
    }
    run.viewer.setTouchRightClickMode(run.touchRightClickMode);
    getDoc().getElementById('x2goRightClickBtn')?.setAttribute('aria-pressed', String(run.touchRightClickMode));
  }

  async function connectBuiltinRdp(): Promise<void> {
    const run = rdpViewerRun;
    if (!run || run.viewer) return;
    const username = ($('rdpUsername')?.value || '').trim();
    const passwordField = $('rdpPassword');
    const password = passwordField?.value || '';
    const domain = ($('rdpDomain')?.value || '').trim();
    const caPem = ($('rdpCaPem')?.value || '').trim();
    // An empty field reuses the site's stored password, but only for the
    // identity that password belongs to; anything else must be typed.
    const reusesStoredPassword = password === '' && run.storedPassword === true && username === (run.siteUsername || '');
    if (!username || (!password && !reusesStoredPassword)) { toast(t('Enter an RDP username and password.'), true); return; }
    const rawWidth = $('rdpWidth')?.value || '';
    const rawHeight = $('rdpHeight')?.value || '';
    const width = Number(rawWidth), height = Number(rawHeight);
    if (!/^[0-9]+$/.test(rawWidth) || !/^[0-9]+$/.test(rawHeight) ||
        !Number.isSafeInteger(width) || !Number.isSafeInteger(height)) {
      toast(t('Invalid or excessive RDP desktop dimensions.'), true); return;
    }
    const surface = getDoc().getElementById('rdpSurface');
    const Viewer = getWin().SSHBossCore?.RdpServiceViewer;
    if (!surface || !Viewer) { closeBuiltinRdp(); toast(t('The built-in RDP viewer is unavailable.'), true); return; }
    try {
      const viewer = new Viewer(surface, { get: path => apiGet(path), post: (path, body) => apiPost(path, body) }, run.tab, error => {
        if (rdpViewerRun !== run) return;
        closeBuiltinRdp();
        toastError(error.message, t('The RDP viewer session ended.'));
      }, () => {
        if (rdpViewerRun !== run) return;
        const status = $('rdpViewerStatus'); if (status) status.textContent = t('RDP desktop');
        if (run.fullscreen && !getDoc().fullscreenElement) {
          const modal = getDoc().getElementById('rdpViewerModal') as unknown as { requestFullscreen?: () => Promise<void> } | null;
          modal?.requestFullscreen?.().catch(() => { /* fullscreen is best-effort */ });
        }
        const keyboard = $('rdpKeyboardBtn');
        if (keyboard) keyboard.hidden = hostCaps()?.platform !== 'android' || !run.viewer?.supportsKeyboard;
        const scroll = getDoc().getElementById('rdpScrollBtn');
        if (scroll) scroll.hidden = hostCaps()?.platform !== 'android';
        const rightClick = getDoc().getElementById('rdpRightClickBtn');
        if (rightClick) rightClick.hidden = hostCaps()?.platform !== 'android';
      }, { canvasAriaLabel: t('Remote desktop'), inputAriaLabel: t('RDP input') }, message => {
        if (rdpViewerRun === run) toast(message, true);
      });
      run.viewer = viewer;
      if (passwordField) passwordField.value = '';
      const form = $('rdpLoginFields'); if (form) form.hidden = true;
      const connect = $('rdpConnectBtn'); if (connect) connect.hidden = true;
      const status = $('rdpViewerStatus'); if (status) status.textContent = t('Connecting to RDP…');
      const outcome = await viewer.open({ tab: run.tab, host: run.host, port: run.port, username, password, domain: domain || undefined,
        width, height, via_ssh: run.viaSsh, tls_only: !!$('rdpTlsOnly')?.checked, ca_pem: caPem || undefined,
        color_depth: run.colorDepth, compression: run.compression, fullscreen: run.fullscreen,
        save_password: !!$('rdpSavePassword')?.checked && password !== '' });
      if (rdpViewerRun === run && outcome && outcome.passwordSaveError) {
        toastError(outcome.passwordSaveError, t('Saving the RDP password failed.'));
      }
      if (rdpViewerRun === run && outcome && outcome.passwordSaved === true && run.siteName) {
        toast(t('RDP password saved for "{name}".', { name: run.siteName }));
        // Refresh the shared site list so the stored-password hint is right
        // the next time a dialog opens.
        try {
          const data = await apiGet<{ sessions?: RemoteDesktopSiteLike[] }>('/api/sessions');
          if (data && Array.isArray(data.sessions)) state.sessions = data.sessions;
        } catch { /* the password was saved; the list reloads on its own schedule */ }
      }
      if (rdpViewerRun === run && status && status.textContent === t('Connecting to RDP…')) status.textContent = t('Connected. Waiting for the remote desktop…');
    } catch (error) {
      if (rdpViewerRun !== run) return;
      closeBuiltinRdp();
      toastError(error instanceof Error ? error.message : '', t('Could not open the RDP viewer.'));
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
        toastError(res && res.error, t('Cannot suspend the X2Go session.'));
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
    try {
      await copyTextThroughCore(text, getWin(), { textareaFallback: false });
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
      toastError(res && res.error, t('Cannot send clipboard to X2Go.'));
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
    // A listed session's backend is fixed by its server-side session type;
    // a fresh session uses the backend picker.
    let backend: string = $('x2goBackendSelect')?.value === 'nx' ? 'nx' : 'kdrive';
    const resumeNow = $('x2goSessionSelect')?.value || '';
    const listedBackend = ($('x2goSessionSelect')?.selectedOptions?.[0] as RemoteDesktopOptionLike | undefined)?.dataset?.backend;
    if (resumeNow && (listedBackend === 'nx' || listedBackend === 'kdrive')) {
      backend = listedBackend;
    }
    if (backend !== 'nx' && (!w.SSHBossCore || !w.SSHBossCore.KDriveViewerSession ||
        typeof w.createImageBitmap !== 'function')) {
      toast(t('This window cannot decode X2Go desktop images.'), true);
      return;
    }
    if (x2goViewerRun) { toast(t('Close the current X2Go desktop first.'), true); return; }
    const width = 1024;
    const height = 768;
    const resumeSessionId = $('x2goSessionSelect')?.value || '';
    const allowClipboard = !!$('x2goClipboardOptIn')?.checked;
    const wantSound = $('x2goSoundOptIn')?.checked !== false;
    const shareDirs = (($('x2goShareDirs')?.value || '') as string).split(';').map(part => part.trim()).filter(Boolean);
    const run: X2GoViewerRun = {
      tab: selectedTab,
      opened: false,
      cancelled: false,
      closeSent: false,
      timer: null,
      viewer: null,
      writes: Promise.resolve(),
      allowClipboard,
      backend,
      resizeObserver: null,
      resizeTimer: null,
      removeResizeListener: null,
      width,
      height,
      touchScrollMode: false,
      touchRightClickMode: false,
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
            if (!result || !result.success) toastError(result && result.error, t('X2Go cleanup could not be confirmed.'));
          })
          .catch(() => toast(t('X2Go cleanup could not be confirmed.'), true))
          .finally(() => {
            if (x2goViewerRun === run) x2goViewerRun = null;
          });
      }
    };
    const postInput = (payload: Record<string, unknown>) => {
      const next = run.writes.then(async () => {
        if (run.cancelled) throw new Error(t('X2Go viewer closed.'));
        const result = await apiPost<{ success?: boolean }>('/api/x2go/input', Object.assign({ tab: run.tab, generation: run.generation }, payload));
        if (!result || !result.success) throw new Error(t('X2Go input failed.'));
      });
      run.writes = next.catch(() => { /* swallow chain break */ });
      return next;
    };
    try {
      if (backend !== 'nx') {
        const ViewerSession = w.SSHBossCore?.KDriveViewerSession;
        if (!ViewerSession) throw new Error(t('This window cannot decode X2Go desktop images.'));
        run.viewer = new ViewerSession(surfaceEl, {
        sendInput: event => postInput({ event }),
        resize: (rw, rh) => postInput({ geometry: { width: rw, height: rh } }),
        close: closeRemote,
        requestMainImage: () => postInput({ geometry: { width: run.width, height: run.height } }),
      }, {
        onSelection: allowClipboard ? text => { void receiveX2GoClipboard(text); } : undefined,
        onSelectionDemand: allowClipboard ? selection => { void sendX2GoClipboard(selection); } : undefined,
        ariaLabel: t('Remote desktop'),
        inputAriaLabel: t('Remote desktop text input'),
        onError: () => {
          if (!run.cancelled) {
            toast(t('The X2Go viewer session ended.'), true);
            closeX2GoViewer(true);
          }
        },
        });
      }
      const openPayload: Record<string, unknown> = {
        tab: selectedTab,
        desktop: previous.data.desktop,
        width,
        height,
        allow_clipboard: allowClipboard,
        backend,
        sound: wantSound,
        share_dirs: shareDirs,
      };
      if (resumeSessionId) openPayload.resume_session_id = resumeSessionId;
      const savedX2Go = state.tabs?.find(tb => Number(tb.id) === selectedTab)?.session;
      if (savedX2Go) {
        if (typeof savedX2Go.x2go_link === 'string' && savedX2Go.x2go_link.trim()) openPayload.link = savedX2Go.x2go_link.trim().toLowerCase();
        if (typeof savedX2Go.x2go_pack === 'string' && savedX2Go.x2go_pack.trim()) openPayload.pack = savedX2Go.x2go_pack.trim().toLowerCase();
        if (typeof savedX2Go.x2go_command === 'string' && savedX2Go.x2go_command.trim()) openPayload.command = savedX2Go.x2go_command.trim();
      }
      const opened = await apiPost<{
        success?: boolean;
        error?: string;
        generation?: string;
        resumed?: boolean;
        viewer?: string;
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
      if (!run.opened) throw new Error((opened && opened.error) || t('Could not open X2Go.'));
      if (backend === 'nx' && opened.viewer === 'browser') {
        // The service renders this NX session into a private Xvfb display
        // and streams frames like KDrive; the viewer below is created with
        // a no-op resize because the display size is fixed at open.
        const NxViewer = w.SSHBossCore?.NxViewerSession;
        if (!NxViewer) throw new Error(t('This window cannot decode X2Go desktop images.'));
        run.viewer = new NxViewer(surfaceEl, {
          sendInput: event => postInput({ event }),
          resize: () => Promise.resolve(),
          close: closeRemote,
          requestMainImage: () => Promise.resolve(),
        }, {
          onSelection: allowClipboard ? text => { void receiveX2GoClipboard(text); } : undefined,
          onSelectionDemand: allowClipboard ? selection => { void sendX2GoClipboard(selection); } : undefined,
          ariaLabel: t('Remote desktop'),
          inputAriaLabel: t('Remote desktop text input'),
          onError: () => {
            if (!run.cancelled) {
              toast(t('The X2Go viewer session ended.'), true);
              closeX2GoViewer(true);
            }
          },
        });
      } else if (backend === 'nx') {
        // The desktop is drawn by the local nxproxy process, not into this
        // page; poll slowly only to notice when that session ends.
        if (statusEl) statusEl.textContent = t('NX session running — the desktop is shown by nxproxy in a window on this computer. Use Suspend to resume it later or Close to terminate it.');
        const fitBtn = $('x2goFitWindowBtn'); if (fitBtn) fitBtn.hidden = true;
        if (sendBtn) sendBtn.style.display = 'none';
        const nxPoll = async (): Promise<void> => {
          if (run.cancelled) return;
          try {
            const reply = await apiGet<{ success?: boolean; error?: string; message?: { type?: string; running?: boolean } }>(
              '/api/x2go/poll?tab=' + encodeURIComponent(run.tab) + '&generation=' + encodeURIComponent(run.generation || ''));
            if (run.cancelled) return;
            if (!reply || !reply.success) throw new Error((reply && reply.error) || t('NX session ended.'));
            if (reply.message && reply.message.type === 'nx-session' && reply.message.running === false) {
              toast(t('The NX session ended.'), true);
              closeX2GoViewer(true);
              return;
            }
          } catch (error) {
            if (!run.cancelled) {
              toastError(String(error), t('The NX session ended.'));
              closeX2GoViewer(true);
            }
            return;
          }
          if (!run.cancelled) run.timer = setTimeout(() => { void nxPoll(); }, 2000);
        };
        void nxPoll();
        return;
      }
      const fitBtnK = $('x2goFitWindowBtn'); if (fitBtnK) fitBtnK.hidden = false;
      // Touch input is available for the KDrive desktop; reveal the same
      // touch/keyboard controls RDP exposes. The keyboard button also needs a
      // viewer that reports text support.
      const x2goKb = $('x2goKeyboardBtn');
      const x2goScroll = getDoc().getElementById('x2goScrollBtn');
      const x2goRight = getDoc().getElementById('x2goRightClickBtn');
      if (x2goKb) x2goKb.hidden = !run.viewer?.supportsKeyboard;
      if (x2goScroll) { x2goScroll.hidden = false; x2goScroll.setAttribute('aria-pressed', 'false'); }
      if (x2goRight) { x2goRight.hidden = false; x2goRight.setAttribute('aria-pressed', 'false'); }
      if (run.viewer && (run.touchScrollMode || run.touchRightClickMode)) {
        run.viewer.setTouchScrollMode(run.touchScrollMode);
        run.viewer.setTouchRightClickMode(run.touchRightClickMode);
      }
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
          if (!reply || !reply.success) throw new Error((reply && reply.error) || t('X2Go connection ended.'));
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
            toastError(String(error), t('The X2Go viewer session ended.'));
            closeX2GoViewer(true);
          }
        }
      };
      void poll();
    } catch (error) {
      if (!run.cancelled) {
        toastError(String(error), t('Could not open X2Go.'));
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
        ? scripts.map(script => base64ShellCommand(script, utf8ToBase64)).join(' && ')
        : base64ShellCommand(edited, utf8ToBase64);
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
    void copyScriptToClipboard(getScriptEditorValue('remoteDesktopScript'), {
      doc: getDoc(),
      toast,
      t,
    });
  }

  return {
    openRemoteDesktop,
    activeRemoteDesktopScriptInfo,
    updateRemoteDesktopScriptToolbarState,
    onRemoteDesktopScriptInput,
    loadRemoteDesktopScriptForEdit,
    saveCustomRemoteDesktopScript,
    resetCustomRemoteDesktopScript,
    remoteDesktopSelectionChanged,
    remoteDesktopKindChanged,
    remoteDesktopBackendChanged,
    updateRemoteDesktopScript,
    checkRemoteDesktop,
    refreshX2GoSessions,
    terminateSelectedX2GoSession,
    launchRemoteDesktop,
    openBuiltinRdp,
    connectBuiltinRdp,
    closeBuiltinRdp,
    showRdpKeyboard,
    toggleRdpScrollMode,
    toggleRdpRightClickMode,
    showX2GoKeyboard,
    toggleX2GoScrollMode,
    toggleX2GoRightClickMode,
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

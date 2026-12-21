/**
 * Commander page application runtime.
 *
 * Extracted from the inline `<script>` block in `ui/web/index.html` so all
 * shipped frontend code is strictly typechecked by TypeScript and lowered to
 * the minimum Android WebView syntax target (`chrome69`) by `esbuild`.
 *
 * `ui/web/index.html` retains only the empty `GUI_CATALOGS` placeholder that
 * `cargo xtask ui-build` fills from `locales/*.json`.
 */

import type * as CoreTypes from './index.js';

declare const GUI_CATALOGS: Record<string, Record<string, string>>;

declare global {
  interface Window {
    SSHBOSS_LANGUAGE?: string;
    SSHBossBuildVersion?: string;
    SSHBossCore: typeof CoreTypes & Record<string, any>;
    SSHBossEditor?: { mount: (host: HTMLElement, options: Record<string, any>) => any };
    SSHBossTransport?: CoreTypes.TransportClient | null;
    SSHBossKeySession?: typeof CoreTypes.SSHBossKeySession;
    __SSHBOSS_TERMINAL_LABEL__?: string;
    __testHostCapabilities?: (platform?: string, overrides?: Record<string, unknown>) => any;
    [key: string]: any;
  }
}

interface PaneState {
  path: string;
  entries: any[];
  selection: Set<string>;
  lastClicked: string | null;
  sortKey: string | null;
  sortDir: string;
  filter: string;
  filterMatches: Set<number> | null;
  [key: string]: any;
}

interface CommanderState {
  hostCapabilities: CoreTypes.HostCapabilitiesResponse | null;
  tabs: any[];
  activeTab: any;
  focusPane: 'local' | 'remote';
  local: PaneState;
  remote: PaneState;
  sessions: any[];
  workspaces: any[];
  selectedSite: any;
  queue: any[];
  paused: boolean;
  editor: Record<string, any>;
  syncPlan: any;
  syncExcludedPaths?: string[];
  syncPreviewSignature?: string;
  showHidden: boolean;
  syncBrowse: boolean;
  explorer: boolean;
  compareCriteria: string;
  compareIncludeDirs: boolean;
  dragSide: string | null;
  supportedEncodings?: any[];
  externalEditorSupported?: boolean;
  protocolDefaultPorts?: Record<string, number>;
  [key: string]: any;
}

interface SSHBossAppWindow extends Window {
  SSHBOSS_LANGUAGE?: string;
  SSHBossBuildVersion?: string;
  SSHBossCore: typeof CoreTypes & Record<string, any>;
  SSHBossEditor?: { mount: (host: HTMLElement, options: Record<string, any>) => any };
  SSHBossTransport?: CoreTypes.TransportClient | null;
  SSHBossKeySession?: typeof CoreTypes.SSHBossKeySession;
  __testHostCapabilities?: (platform?: string, overrides?: Record<string, unknown>) => any;
  [key: string]: any;
}

const win = window as unknown as SSHBossAppWindow;
const SSHBossCore = win.SSHBossCore;

function normalizeLanguage(value: unknown): string | null {
  const locale = String(value || '').split(/[.@]/)[0]!.replace(/-/g, '_');
  const exact = Object.keys(GUI_CATALOGS).find(key => key.toLowerCase() === locale.toLowerCase());
  if (exact) return exact;
  const base = locale.toLowerCase().split('_')[0] || '';
  return Object.prototype.hasOwnProperty.call(GUI_CATALOGS, base) ? base : null;
}
let languagePreference = '';
try { languagePreference = localStorage.getItem('sshboss-language') || ''; }
catch (error: any) { /* storage may be disabled */ }
const language = normalizeLanguage(languagePreference) ||
  normalizeLanguage(window.SSHBOSS_LANGUAGE) ||
  (navigator.languages || [navigator.language]).map(normalizeLanguage).find(Boolean) || 'en';
const languageTag = language.replace(/_/g, '-');
const pluralRules = new Intl.PluralRules(languageTag);

function t(message: any, values?: Record<string, any>): string {
  const catalog = GUI_CATALOGS[language] || GUI_CATALOGS.en || {};
  // Most callers pass a literal or a catalog key, but a few translate a
  // value that came from a payload - a transfer's type or status, say.
  // 'undefined.replace' threw out of the render that was drawing it, so
  // one undescribed task emptied the whole transfer queue.
  const text = message === null || message === undefined ? '' : String(message);
  const template = Object.prototype.hasOwnProperty.call(catalog, text) ? (catalog[text] ?? text) : text;
  // Replacement values are literal data, never HTML, code or more templates.
  return template.replace(/\{([a-z]+)\}/g, (token, key) =>
    values && Object.prototype.hasOwnProperty.call(values, key) ? String(values[key]) : token);
}
function tn(one: string, other: string, count: number, values?: Record<string, any>): string {
  return t(pluralRules.select(count) === 'one' ? one : other,
    Object.assign({}, values, {count}));
}
function translateReason(reason: any): string {
  return SSHBossCore.translateReason(reason, t);
}
function sideLabel(side: any): string {
  return SSHBossCore.sideLabel(side, t);
}

const LANGUAGE_NAMES: Record<string, string> = {en:'English', es:'Español', de:'Deutsch', fr:'Français',
  it:'Italiano', pt:'Português', pt_BR:'Português (Brasil)', nl:'Nederlands',
  pl:'Polski', cs:'Čeština', ru:'Русский', ja:'日本語', zh:'中文（简体）',
  zh_TW:'中文（繁體）', ko:'한국어', sv:'Svenska', da:'Dansk', fi:'Suomi',
  hu:'Magyar', ro:'Română', tr:'Türkçe', uk:'Українська', ca:'Català',
  hr:'Hrvatski', sk:'Slovenčina', sl:'Slovenščina', lt:'Lietuvių',
  be:'Беларуская', mk:'Македонски', sr:'Српски', ta:'தமிழ்', nb:'Norsk'};
function fillLanguageSelect() {
  const select = $('languageSelect') as HTMLSelectElement | null;
  if (!select) return;
  const kept = select.value;
  while (select.options.length > 1) select.remove(1);
  Object.keys(GUI_CATALOGS).sort().forEach(code => {
    const option = document.createElement('option');
    option.value = code;
    option.lang = code.replace(/_/g, '-');
    option.textContent = LANGUAGE_NAMES[code] || code;
    select.appendChild(option);
  });
  select.value = kept;
}
function localizeStaticPage() {
  fillLanguageSelect();
  document.documentElement.lang = languageTag;
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    if (!node.parentElement || node.parentElement.closest('script,style,code,kbd')) continue;
    const original = node.textContent || '';
    const key = original.trim();
    if (key && Object.prototype.hasOwnProperty.call(GUI_CATALOGS.en, key)) {
      node.textContent = original.slice(0, original.indexOf(key)) + t(key) +
        original.slice(original.indexOf(key) + key.length);
    }
  }
  for (const node of document.querySelectorAll('[title],[aria-label],[placeholder]')) {
    for (const attribute of ['title', 'aria-label', 'placeholder']) {
      if (node.hasAttribute(attribute)) node.setAttribute(attribute, t(node.getAttribute(attribute)));
    }
  }
  ($('languageSelect') as HTMLSelectElement).value = languagePreference;
}
function changeLanguage(value: string) {
  if (value && !Object.prototype.hasOwnProperty.call(GUI_CATALOGS, value)) return;
  if (state.editor.dirty && !confirm(t('Close without saving your changes?'))) {
    ($('languageSelect') as HTMLSelectElement).value = languagePreference;
    return;
  }
  try {
    if (value) localStorage.setItem('sshboss-language', value);
    else localStorage.removeItem('sshboss-language');
  } catch (error: any) {
    toast(t('Cannot store the language preference.'), true);
    ($('languageSelect') as HTMLSelectElement).value = languagePreference;
    return;
  }
  // Only the page reloads. Backend sessions and queued transfers remain live.
  window.location.reload();
}
localizeStaticPage();

/* ------------------------------------------------------------------ *
 * State                                                              *
 * ------------------------------------------------------------------ */
const state: CommanderState = {
  hostCapabilities: null,
  tabs: [],
  activeTab: null,
  focusPane: 'local',
  local: { path: '', entries: [], selection: new Set(), lastClicked: null, sortKey: null, sortDir: 'asc', filter: '', filterMatches: null },
  remote: { path: '/', entries: [], selection: new Set(), lastClicked: null, sortKey: null, sortDir: 'asc', filter: '', filterMatches: null },
  sessions: [],
  workspaces: [],
  selectedSite: null,
  queue: [],
  paused: false,
  editor: { path: '', content: '', original: '', baseMtime: 0, dirty: false },
  syncPlan: null,
  showHidden: (() => {
    try { return localStorage.getItem('sshboss-show-hidden') !== '0'; }
    catch (error: any) { return true; }
  })(),
  /* Synchronized browsing (SSHBoss's): entering a directory in one
   * pane carries the other one along when the counterpart exists. */
  syncBrowse: (() => {
    try { return localStorage.getItem('sshboss-sync-browse') === '1'; }
    catch (error: any) { return false; }
  })(),
  explorer: (() => {
    try { return localStorage.getItem('sshboss-explorer') === '1'; }
    catch (error: any) { return false; }
  })(),
  compareCriteria: (() => {
    try { return localStorage.getItem('sshboss-compare-criteria') || 'time_or_size'; }
    catch (error: any) { return 'time_or_size'; }
  })(),
  compareIncludeDirs: (() => {
    try { return localStorage.getItem('sshboss-compare-include-dirs') !== '0'; }
    catch (error: any) { return true; }
  })(),
  dragSide: null
};

function $(id: string): any { return document.getElementById(id); }

function applyTheme(theme: string) {
  const next = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  const meta = document.querySelector('meta[name="theme-color"]') as HTMLMetaElement | null;
  if (meta) meta.content = next === 'dark' ? '#0e131a' : '#edf1f6';
  const nextLabel = next === 'dark' ? t("Switch to light theme") : t("Switch to dark theme");
  const toggle = $('themeToggleMenuItem');
  if (toggle) toggle.textContent = nextLabel;
  const toggleBtn = $('themeToggleBtn');
  if (toggleBtn) {
    toggleBtn.title = nextLabel;
    toggleBtn.setAttribute('aria-label', nextLabel);
  }
}

function toggleTheme() {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  try { localStorage.setItem('sshboss-theme', next); }
  catch (error: any) { /* keep the current theme for this run */ }
}

try {
  const savedTheme = localStorage.getItem('sshboss-theme');
  applyTheme(savedTheme === 'light' ? 'light' : 'dark');
} catch (error: any) {
  applyTheme('dark');
}
updateHiddenFilesMenuLabel();

// Interface scale: one multiplier for the type, spacing and control tokens in theme.css.
const UI_SCALE_STEPS = [0.9, 1, 1.15, 1.3, 1.5];
function readUiScale() {
  try {
    const raw = parseFloat(localStorage.getItem('sshboss-ui-scale') || '');
    return UI_SCALE_STEPS.includes(raw) ? raw : 1;
  } catch (error: any) { return 1; }
}
function applyUiScale(scale: number) {
  document.documentElement.style.setProperty('--ui-scale', String(scale));
  const item = $('uiScaleMenuItem');
  if (item) item.textContent = t('Interface scale') + ': ' + Math.round(scale * 100) + '%';
}
function cycleUiScale() {
  const current = readUiScale();
  const next = UI_SCALE_STEPS[(UI_SCALE_STEPS.indexOf(current) + 1) % UI_SCALE_STEPS.length] ?? 1;
  applyUiScale(next);
  try { localStorage.setItem('sshboss-ui-scale', String(next)); }
  catch (error: any) { /* keep the scale for this run */ }
  toast(t('Interface scale') + ': ' + Math.round(next * 100) + '%', false);
}
applyUiScale(readUiScale());

function closeMenus() {
  document.querySelectorAll('.menu-group.open').forEach(group => {
    group.classList.remove('open');
    const trigger = group.querySelector('.menu-item');
    if (trigger) trigger.setAttribute('aria-expanded', 'false');
  });
}

function toggleMenu(id: string, trigger?: any): void {
  const target = $(id);
  const group = trigger && trigger.closest('.menu-group');
  const wasOpen = group && group.classList.contains('open');
  closeMenus();
  if (group && target && !wasOpen) {
    group.classList.add('open');
    trigger.setAttribute('aria-expanded', 'true');
  }
}

function menuAction(action?: () => void) {
  closeMenus();
  if (typeof action === 'function') action();
}

document.addEventListener('click', event => {
  const target = event.target as Element | null;
  if (!target || !target.closest || !target.closest('.menu-group')) closeMenus();
});

async function api(url: string, options?: Record<string, any>): Promise<any> {
  options = options || {};
  const method = (options.method || 'GET').toUpperCase();
  let parsedBody = {};
  if (typeof options.body === 'string' && options.body.length > 0) {
    try { parsedBody = JSON.parse(options.body); } catch (error: any) { parsedBody = {}; }
  }
  if (!window.SSHBossTransport) {
    toast(t("This page only runs inside the SSHBoss application."), true);
    return { success: false, error: 'no native shell' };
  }
  try {
    return await window.SSHBossTransport.request(method, url, parsedBody);
  } catch (error: any) {
    // API errors can carry actionable data such as a host-key challenge
    // or overwrite conflicts. Do not discard it as a transport failure.
    if (error && error.payload && typeof error.payload === 'object') {
      return Object.assign({}, error.payload, { success: false });
    }
    if (error && (error.status === 401 || error.status === 403)) {
      toast(errorMessage(error.message, t("The backend refused this request.")), true);
      return { success: false, error: error.message || 'refused' };
    }
    toast(t("Cannot reach the SSHBoss backend: {error}", {error: String(error)}), true);
    return { success: false, error: String(error) };
  }
}
function apiGet(url: string): Promise<any> { return api(url); }
function apiPost(url: string, body?: any): Promise<any> {
  return api(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {})
  });
}

function errorMessage(detail: any, fallback?: any): string {
  return SSHBossCore.errorMessage(detail, fallback, t);
}

/* Where an error goes. A popup was gone after four seconds and took the
 * diagnostic with it, so an error is a log entry in the Logs panel now:
 * it stays readable, and the count on the tab says one arrived while
 * another panel was up. A notice is still a popup - it confirms an action
 * the person just took, and there is nothing to read back later. */
let toastTimer: any = null;
function toast(message: any, isError: any = false): void {
  if (isError) { addClientLog(message, 'error'); return; }
  const box = $('toast');
  box.textContent = message;
  box.className = 'toast show';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.className = 'toast'; }, 4000);
}

function formatBytes(bytes: any): string {
  return SSHBossCore.formatByteCount(bytes, { locale: languageTag });
}

function escapeHtml(text: any): string {
  return SSHBossCore.escapeHtml(text);
}

function encodePath(value: any) {
  return SSHBossCore.encodePath(value);
}

function encodeSafSegment(name: any) {
  return SSHBossCore.encodeSafSegment(name);
}

function isSymlinkEntry(entry: any): boolean {
  return SSHBossCore.isSymlinkEntry(entry);
}

function isBrokenEntry(entry: any): boolean {
  return SSHBossCore.isBrokenEntry(entry);
}

function formatEntryDate(entry: any) {
  return SSHBossCore.formatEntryDate(entry, languageTag);
}

function joinPath(base: any, name: any, _remote?: boolean): string {
  return SSHBossCore.joinPath(base, name);
}

function parentPath(path: any): string {
  return SSHBossCore.parentPath(path);
}

/* A granted Android folder is a content:// tree URI rather than a pathname.
 * Going up from a document has to keep Android's own encoding intact:
 * splitting on the last '/' and re-joining would corrupt an encoded
 * document id such as primary%3ADownload%2Fphotos. */
function safParentPath(uri: any) {
  return SSHBossCore.safParentPath(uri);
}

/* A tree URI with no document below it is the granted folder itself, so it
 * has no parent to go up to. */
function safAtTreeRoot(uri: any) {
  return SSHBossCore.safAtTreeRoot(uri);
}

function isSafPath(path: any) {
  return SSHBossCore.isSafPath(path);
}

function localParentPath(path: any): string {
  return SSHBossCore.localParentPath(path);
}

function activeTab(): any {
  // state.tabs comes from a JSON response, so an entry that is not an
  // object is possible; reading '.id' off one threw out of the status
  // poll and left the page with no tabs at all.
  return state.tabs.find((tab: any) => tab && tab.id === state.activeTab) || null;
}
function tabId(): any {
  const tab = activeTab();
  return tab ? tab.id : null;
}

/* ------------------------------------------------------------------ *
 * Status, tabs and panes                                             *
 * ------------------------------------------------------------------ */

async function refreshStatus() {
  const data = await apiGet('/api/status');
  /* A reply that says the request itself failed carries no tabs. Drawing it
   * anyway emptied the tab strip and put "Disconnected" on the badge for a
   * backend that had not answered, which is not the same thing as a server
   * that went away - and this is asked on a timer and whenever the window is
   * looked at again, so one unreachable moment was enough to blank the page. */
  if (!data || data.success === false) return;
  // 'data.tabs || []' handed back any truthy value, so an object or a
  // string reached state.tabs and the first activeTab() threw
  // 'state.tabs.find is not a function' out of an async poll: the tab
  // strip and the status bar stopped updating and nothing said why.
  // An entry that is not an object is dropped for the same reason: the
  // tab strip read '.id' off it and threw.
  state.tabs = Array.isArray(data.tabs)
    ? data.tabs.filter((tab: any) => tab && typeof tab === 'object')
    : [];
  state.activeTab = data.active_tab !== undefined ? data.active_tab : null;
  if (data.protocol_default_ports && typeof data.protocol_default_ports === 'object') {
    state.protocolDefaultPorts = data.protocol_default_ports;
  }
  if (Array.isArray(data.supported_encodings) && data.supported_encodings.length) {
    state.supportedEncodings = data.supported_encodings;
    populateEncodingSelects();
  }
  if (typeof data.external_editor_supported === 'boolean') {
    state.externalEditorSupported = data.external_editor_supported;
    updateExternalEditorControls();
  }
  const tab = activeTab();
  if (tab) {
    state.local.path = tab.local_dir || state.local.path;
    state.remote.path = tab.remote_dir || state.remote.path;
    if (tab.observed_hostkey && (!tab.session || tab.session.hostkey === '*')) {
      showHostKeyBar(tab);
    } else if ($('hostKeyBar')) {
      $('hostKeyBar').style.display = 'none';
    }
  } else if ($('hostKeyBar')) {
    $('hostKeyBar').style.display = 'none';
  }
  state.paused = !!data.paused;
  // The right pane is not always remote: a local-to-local tab has two
  // directories of this machine. The title says which one this is.
  const remoteTitle = $('remotePaneTitle');
  if (remoteTitle) remoteTitle.textContent = tab && tab.is_local ? t('Local') : t('Remote');
  $('pauseBtn').textContent = state.paused ? t("Resume") : t("Pause");
  $('statusBadge').className = tab && tab.connected ? 'badge-connected' : 'badge-disconnected';
  $('statusBadge').textContent = tab ? (tab.connected ? t("Connected: {name}", {name: tab.name}) : t("Disconnected: {name}", {name: tab.name}))
                                     : t("Disconnected");
  renderTabs();
  try { updateRemoteDesktopButton(); } catch (_: any) {}
  try { updateVaultKeyInstallButton(); } catch (_: any) {}
}

/* The interpreter's `copyid` is the one implementation of installing a public
 * key, and the console and this button both run it, so the button is offered
 * exactly where that command can work: a connected SSH-family session. A
 * local tab has no server to install anything on, and an FTP or WebDAV tab
 * has no channel to run the command through. */
function canInstallVaultKey(tab: any) {
  if (!tab || !tab.connected || tab.is_local) return false;
  if (typeof tab.can_install_ssh_key === 'boolean') return tab.can_install_ssh_key;
  const protocol = String((tab.session && tab.session.protocol) || tab.protocol || '').toLowerCase();
  return ['sftp', 'scp', 'ssh'].includes(protocol);
}
function updateVaultKeyInstallButton() {
  const available = canInstallVaultKey(activeTab());
  for (const id of ['installVaultKeyBtn', 'installVaultKeyMenuItem']) {
    const button = $(id);
    if (button) button.hidden = !available;
  }
}
function updateRemoteDesktopButton() {
  const active = activeTab();
  const rawProto = active && active.connected
    ? ((active.session && active.session.protocol) || active.protocol || '')
    : '';
  const activeProto = String(rawProto).toLowerCase();
  if ($('remoteS3Btn')) $('remoteS3Btn').hidden = activeProto !== 's3';
  if ($('remoteDavBtn')) $('remoteDavBtn').hidden = activeProto !== 'dav' && activeProto !== 'webdav';
  if ($('remoteFxpBtn')) $('remoteFxpBtn').hidden = !(active && active.connected && !active.is_local);
  const protoBadge = $('remoteProtoBadge');
  if (protoBadge) {
    if (active && active.connected && !active.is_local && activeProto) {
      protoBadge.textContent = activeProto.toUpperCase();
      protoBadge.hidden = false;
    } else {
      protoBadge.textContent = '';
      protoBadge.hidden = true;
    }
  }
  const btn = $('remoteDesktopToolbarBtn');
  if (!btn) return;
  const hasSsh = (state.tabs||[]).some(t=> t.connected && t.session && ['sftp','scp','ssh','x2go'].includes((t.session.protocol||'').toLowerCase()));
  btn.style.opacity = hasSsh ? '1' : '.72';
  btn.title = hasSsh ? t('Open remote desktop (RDP via SSH)') : t('Open remote desktop — connect an SSH session first, then check/install xrdp etc. via the prompt');
  if (!hasSsh) { btn.classList.remove('is-new'); return; }
  if (!btn.dataset.pulsed) {
    btn.dataset.pulsed = '1';
    btn.classList.add('is-new');
    setTimeout(()=> btn.classList.remove('is-new'), 6200);
  }
}

function renderTabs() {
  const strip = $('tabStrip');
  const scrollLeft = strip.scrollLeft;
  const focusedClose = document.activeElement && document.activeElement.closest('.tab-close');
  const focusedId = focusedClose && strip.contains(focusedClose)
    ? focusedClose.parentElement?.dataset.tabId || null : null;
  let restoreFocus: HTMLElement | null = null;
  strip.innerHTML = '';
  if ($('emptyTabHint')) $('emptyTabHint').hidden = state.tabs.length > 0;
  for (const tab of state.tabs) {
    const div = document.createElement('div');
    div.className = 'session-tab' + (tab.id === state.activeTab ? ' active' : '');
    div.dataset.tabId = String(tab.id);
    const rawColor = (tab.session && tab.session.color) ||
      ((state.sessions || []).find((s: any) => tab.site && s.name === tab.site) || {}).color || '';
    if (/^#[0-9a-f]{6}$/i.test(rawColor)) {
      div.style.borderTopColor = rawColor;
      div.dataset.color = rawColor.toLowerCase();
    }
    div.innerHTML = '<span class="dot ' + (tab.connected ? 'on' : 'off') + '"></span>' +
      '<span>' + escapeHtml(tab.name) + '</span>' +
      '<button type="button" class="tab-close">✕</button>';
    const closeButton = div.querySelector('.tab-close') as HTMLButtonElement | null;
    if (closeButton) closeButton.setAttribute('aria-label', t('Close') + ': ' + tab.name);
    if (closeButton) closeButton.title = t('Close') + ': ' + tab.name;
    if (focusedId !== null && focusedId === String(tab.id)) restoreFocus = closeButton;
    if (closeButton) closeButton.addEventListener('click', (event) => { event.stopPropagation(); closeTab(tab.id); });
    div.addEventListener('click', () => selectTab(tab.id));
    strip.appendChild(div);
  }
  if (restoreFocus) restoreFocus.focus({ preventScroll: true });
  strip.scrollLeft = scrollLeft;
  renderRemoteEmptyHub();
}

function showHostKeyBar(tab: any) {
  $('hostKeyText').textContent = t("Accepted the host key {key} without checking it (session \"{name}\").", {key: tab.observed_hostkey, name: tab.name});
  $('hostKeyBar').style.display = 'flex';
}

async function pinHostKey() {
  const tab = activeTab();
  if (!tab || !tab.observed_hostkey) return;
  const fingerprint = tab.observed_hostkey.split(' ').pop();
  const name = prompt(t("Save this host key in which stored session?"), tab.name);
  if (!name) return;
  const session = Object.assign({}, tab.session, { hostkey: fingerprint });
  const result = await apiPost('/api/sessions/save', { name: name, session: session, pin_hostkey: true });
  if (result.success) {
    tab.session.hostkey = fingerprint;
    $('hostKeyBar').style.display = 'none';
    toast(t("The host key is now pinned for \"{name}\".", {name}));
    loadSessions();
  } else {
    toast(errorMessage(result.error, t("Cannot save the session.")), true);
  }
}

async function selectTab(id: any) {
  ++localListingGeneration; ++remoteListingGeneration;
  state.local.selection.clear(); state.remote.selection.clear();
  state.local.entries = []; state.remote.entries = [];
  renderPane('local'); renderPane('remote');
  await apiPost('/api/tabs/select', { tab: id });
  state.activeTab = id;
  state.local.selection.clear();
  state.remote.selection.clear();
  await refreshStatus();
  await loadLocal(state.local.path);
  if (activeTab() && activeTab().connected) await loadRemote(state.remote.path);
}

async function closeTab(id: any): Promise<any> {
  const result = await apiPost('/api/tabs/close', { tab: id });
  if (!result.success) { toast(errorMessage(result.error, t('Cannot close the session.')), true); return; }
  await refreshStatus();
  await loadLocal(state.local.path);
  await loadRemote(state.remote.path);
}

async function disconnectActiveTab() {
  const tab = activeTab();
  if (!tab) { toast(t("There is no active session.")); return; }
  await closeTab(tab.id);
}

function newTab() { openSiteManager(); }

async function openNewLocalTabPrompt() {
  const baseDir = state.local.path || '/';
  const otherRaw = prompt(t('Second local directory:'), baseDir);
  if (otherRaw === null) return;
  const otherDir = otherRaw.trim();
  if (!otherDir) {
    toast(t('A destination directory is required.'), true);
    return;
  }
  const result = await apiPost('/api/tabs/local', {
    local_dir: state.local.path || otherDir,
    other_local_dir: otherDir,
  });
  if (!result || !result.success) {
    toast(errorMessage(result && result.error, t('Cannot open local tab.')), true);
    return;
  }
  await refreshStatus();
  if (result.tab && result.tab.id !== undefined && result.tab.id !== null) {
    state.activeTab = result.tab.id;
  }
  await refreshPanes(null);
  toast(t('Opened local tab {name}.', { name: (result.tab && result.tab.name) || otherDir }));
}

/* An unknown host key is a question, not an error: show what the server
 * offered and let the user pin it. */
let pendingChallenge: any = null;
const automaticChallenges: any[] = [];
let verifyingHostKey = false;
function showNextAutomaticChallenge() {
  if (!pendingChallenge && !verifyingHostKey && automaticChallenges.length) showHostKeyChallenge(automaticChallenges.shift());
}

function showHostKeyChallenge(challenge: any): void {
  if (!challenge || !challenge.fingerprint) return;
  pendingChallenge = challenge;
  hostKeyCompletion = null;
  $('hostKeyTitle').textContent = t(challenge.changed ? "Changed host key" : "Unknown host key");
  const question = challenge.changed
    ? t("{host} (port {port}) offers a different key from the expected or cached key. The connection may be intercepted. Do not connect until you have independently verified this change:", {host: challenge.host, port: challenge.port})
    : t("{host} (port {port}) offers this key, and it is not cached yet. Connect only if the fingerprint is the one you expect:", {host: challenge.host, port: challenge.port});
  $('hostKeyQuestion').textContent = (challenge.role === 'tunnel' ? t("SSH tunnel host") + ': ' : '') + question;
  $('hostKeyFingerprint').textContent = challenge.fingerprint;
  $('hostKeyRemember').checked = !challenge.changed;
  openModal('hostKeyModal');
}

async function acceptHostKey() {
  const challenge = pendingChallenge;
  if (!challenge) return;
  pendingChallenge = null;
  const completion = hostKeyCompletion;
  hostKeyCompletion = null;
  closeModal('hostKeyModal');
  addClientLog(t('Host key approved for this attempt; continuing connection.'), 'info');
  const progressPoll = setInterval(refreshLogs, 1000);
  verifyingHostKey = true;
  const result = await apiPost('/api/tabs/verify', {
    tab: challenge.tab,
    fingerprint: challenge.fingerprint,
    role: challenge.role || 'destination',
    remember: $('hostKeyRemember').checked,
    name: challenge.name || ''
  });
  clearInterval(progressPoll);
  verifyingHostKey = false;
  await refreshLogs();
  if (result.success) {
    if (result.warning) toast(result.warning, true);
    state.activeTab = result.tab.id;
    await refreshStatus();
    await loadLocal(state.local.path);
    if (['rdp', 'x2go'].includes(((result.tab.session && result.tab.session.protocol) || result.tab.protocol || '').toLowerCase())) openRemoteDesktop(result.tab.id);
    else await loadRemote(state.remote.path);
    addClientLog(t('Connection established.'), 'success');
    toast(t("Connected, with that host key pinned."));
    if (completion) completion(result.tab.id);
  } else if (result.challenge) {
    // A tunnel and destination may each need a separate host-key decision.
    // This is another question, not an authentication failure.
    addClientLog(t('Host-key verification is required before connecting.'), 'info');
    showHostKeyChallenge(result.challenge);
    hostKeyCompletion = completion;
  } else {
    // A verified host key is not the user's private key: authentication or
    // key loading can fail after verification, so do not blame the host key.
    toast(errorMessage(result.error, t("Connection failed after host-key verification.")), true);
    if (completion) completion(null);
  }
  showNextAutomaticChallenge();
}

async function cancelHostKey() {
  const challenge = pendingChallenge;
  const completion = hostKeyCompletion;
  pendingChallenge = null;
  hostKeyCompletion = null;
  closeModal('hostKeyModal');
  if (challenge) {
    const result = await apiPost('/api/tabs/close', { tab: challenge.tab });
    if (!result.success) { showHostKeyChallenge(challenge); toast(errorMessage(result.error, t('Cannot close the session.')), true); return; }
    addClientLog(t('Connection abandoned.'), 'info');
    toast(t("Connection abandoned."), true);
  }
  if (completion) completion(null);
  showNextAutomaticChallenge();
}

async function reconnectTab() {
  const tab = activeTab();
  if (!tab) return;
  const result = await apiPost('/api/tabs/reconnect', { tab: tab.id });
  if (result.success) {
    toast(t("Reconnected."));
    await refreshStatus();
    if (['rdp', 'x2go'].includes(((result.tab.session && result.tab.session.protocol) || result.tab.protocol || '').toLowerCase())) openRemoteDesktop(result.tab.id);
    else await loadRemote(state.remote.path);
  } else {
    toast(errorMessage(result.error, t("Cannot reconnect.")), true);
    if (result.challenge) showHostKeyChallenge(result.challenge);
    await refreshStatus();
  }
}

/* ------------------------------------------------------------------ *
 * Directory listings                                                 *
 * ------------------------------------------------------------------ */

/* Entries from a listing, with anything that is not an object dropped and
 * a non-array answered with an empty list. The row builder reads '.name'
 * off each entry; a null entry threw out of the listing, which left the
 * pane showing the previous directory's rows under the new path. */
function listingEntries(value: any): any[] {
  return Array.isArray(value)
    ? value.filter((entry: any) => entry && typeof entry === 'object')
    : [];
}

let localListingGeneration = 0;
let remoteListingGeneration = 0;
let localListingQueue = Promise.resolve();
let remoteListingQueue = Promise.resolve();

async function loadLocal(path: any, options: Record<string, any> = {}): Promise<any> {
  const preserveSelection = options.preserveSelection === true;
  const generation = ++localListingGeneration;
  const requestedTab = tabId();
  const previousEntries = state.local.entries;
  if (!preserveSelection) {
    state.local.selection.clear();
    state.local.entries = [];
    renderPane('local');
  }
  const query = path ? '?path=' + encodePath(path) : '';
  const request = () => apiGet('/api/local/list' + query + (query ? '&' : '?') + 'tab=' + requestedTab);
  const pending = localListingQueue.then(request, request);
  localListingQueue = pending.then(() => {}, () => {});
  const data = await pending;
  if (generation !== localListingGeneration || requestedTab !== tabId()) return false;
  if (!data || !data.success) {
    state.local.entries = previousEntries;
    void refreshPaneFilter('local');
    renderPane('local');
    if (data && data.error) toast(errorMessage(data.error, t('Cannot read the directory.')), true);
    return false;
  }
  state.local.path = data.path;
  state.local.entries = listingEntries(data.entries);
  void refreshPaneFilter('local');
  if (preserveSelection && !state.local.filter) pruneInvisibleSelection('local');
  else if (!preserveSelection) state.local.selection.clear();
  $('localPathInput').value = data.path;
  syncLocalRootSelect(data.path);
  renderPane('local');
  return true;
}

/* The local root switcher. Desktop builds list `/` and the home folder,
 * Windows adds its drives, and the Android build adds the app's own storage
 * plus every folder the user granted through the system picker. It lives in
 * the shared bundle so all three apps draw the same control; the page only
 * owns the <select> element and the navigation. */
let localRootSwitcher: any = null;

/* This profile is fetched from the native Rust host once before the vault
 * gate or any platform-only control is mounted. User-agent values describe
 * the WebView, not the integrations registered by the process that owns it. */
async function loadHostCapabilities() {
  const load = window.SSHBossCore && window.SSHBossCore.loadHostCapabilities;
  state.hostCapabilities = typeof load === 'function'
    ? await load(apiGet)
    : null;
  return state.hostCapabilities;
}

function hostCaps() {
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostCapabilities !== 'function') {
    return null;
  }
  // The parser accepts only a complete host response; it never derives OS
  // capabilities from this WebView's navigator fields.
  return window.SSHBossCore.hostCapabilities(state.hostCapabilities);
}

/* The reason a control is missing, or null when this host has it. The page
 * shows the reason instead of a control that could only fail. */
function hostGap(capability: string) {
  const caps = hostCaps();
  if (!caps || (caps as Record<string, any>)[capability]) return null;
  const explain = window.SSHBossCore.hostDifferenceReason;
  return typeof explain === 'function' ? explain(capability as keyof CoreTypes.HostCapabilitiesResponse, caps) : null;
}

/* The reason agent login is not offered, or null when this host has an
 * agent. A unit can pass capabilities in; the live page reads the cached
 * host set. The wording lives in the shared bundle so the hint and the
 * backend's own refusal tell one story. */
function sshAgentGap(caps?: any) {
  const c = caps || hostCaps();
  if (!c || c.sshAgent) return null;
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostDifferenceReason !== 'function') return null;
  return window.SSHBossCore.hostDifferenceReason('sshAgent', c);
}

function updateAgentHint(reason?: any) {
  const hint = $('siteAgentHint');
  if (!hint) return;
  hint.hidden = !reason;
  hint.textContent = reason || '';
}

/* The reason the Kerberos settings cannot work here, or null when this
 * host can attempt them. A unit can pass capabilities in; the live page
 * reads the cached host set. */
function gssapiGap(caps?: any) {
  const c = caps || hostCaps();
  if (!c || c.gssapi) return null;
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostDifferenceReason !== 'function') return null;
  return window.SSHBossCore.hostDifferenceReason('gssapi', c);
}

/* Key exchange is the one Kerberos setting no build honors, so its note
 * shows exactly where the Linux-only note does not: on Linux. */
function gssapiKexGap(caps?: any) {
  const c = caps || hostCaps();
  if (!c || !c.gssapi) return null;
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostDifferenceReason !== 'function') return null;
  return window.SSHBossCore.hostDifferenceReason('gssapiKex', c);
}

function updateGssapiHint() {
  const hint = $('siteGssapiHint');
  if (!hint) return;
  const reason = gssapiGap() || gssapiKexGap();
  hint.hidden = !reason;
  hint.textContent = reason || '';
}

/* The reason a local action is not offered for this path, or null when the
 * path is not a granted Android folder. It mirrors hostGap: the wording
 * lives in the shared bundle so the page and the backend tell one story,
 * and when the bundle is absent the backend's own refusal still applies. */
function safGap(action: any, path: any) {
  if (!window.SSHBossCore || typeof window.SSHBossCore.safLimitationReason !== 'function') return null;
  return window.SSHBossCore.safLimitationReason(action, path);
}

const canGrantFolders = () => {
  const caps = hostCaps();
  return Boolean(
    window.SSHBossCore && typeof window.SSHBossCore.requestAndroidFolder === 'function'
      && caps && caps.safTrees,
  );
};

function initLocalRootSwitcher() {
  const select = $('localRootSelect');
  if (!select || !window.SSHBossCore || typeof window.SSHBossCore.localRootSwitcher !== 'function') {
    return;
  }
  localRootSwitcher = window.SSHBossCore.localRootSwitcher({
    transport: (window.SSHBossTransport || transportShim()) as CoreTypes.TransportClient,
    selectElement: select,
    getTabId: () => tabId(),
    onNavigate: result => {
      state.local.path = result.path;
      state.local.entries = listingEntries(result.entries);
      void refreshPaneFilter('local');
      state.local.selection.clear();
      const tab = activeTab();
      if (tab) tab.local_dir = result.path;
      $('localPathInput').value = result.path;
      renderPane('local');
    },
    onRequestAndroidSafTree: canGrantFolders()
      ? () => window.SSHBossCore.requestAndroidFolder()
      : undefined,
    onError: message => toast(errorMessage(message, t('Cannot read the directory.')), true),
  });
  void localRootSwitcher.refreshRoots(state.local.path);
}

/* Keeps the root selector on the root that contains the current directory
 * without re-reading the roots on every navigation. */
function syncLocalRootSelect(path: any) {
  if (!localRootSwitcher || !path) return;
  localRootSwitcher.render(path);
}

/* The switcher talks to a TransportClient. The shared bundle builds the
 * native one from the window, but the page's own api() already carries the
 * retry/error handling, so this adapter keeps the two honest: the switcher
 * never gets its own idea of the backend. */
function transportShim(): any {
  const parse = (value: any): any => {
    if (value && typeof value === 'object') return value;
    try { return value ? JSON.parse(value) : {}; }
    catch (error: any) { return {}; }
  };
  return {
    async get(url: string) {
      const reply = await api(url).then(parse);
      if (reply && reply.success === false && reply.error) {
        throw new Error(errorMessage(reply.error, t('Cannot read the directory.')));
      }
      return reply;
    },
    async request(method: string, url: string, body?: any) {
      const reply = await api(url, { method, body: JSON.stringify(body || {}) }).then(parse);
      if (reply && reply.success === false && reply.error) {
        const error: any = new Error(errorMessage(reply.error, t('The monitoring request failed.')));
        error.payload = reply;
        throw error;
      }
      return reply;
    },
    async post(url: string, body?: any) { return this.request('POST', url, body); },
  };
}

/* The touch shell. A coarse pointer or a narrow window shows one panel at a
 * time, with bottom navigation, a swipe between the panels, long-press
 * selection and, above a soft keyboard, the Esc/Tab/Ctrl row. The behaviour
 * is in the shared bundle (AppShell); this page only supplies the elements
 * and the actions, so the desktop window and the Android app have the same
 * shell instead of only the desktop layout. */
let appShell: any = null;
let vaultGateSubmitHandler: any = null;

function revealMobileSection(selector: any) {
  const el = document.querySelector(selector);
  if (el && typeof el.scrollIntoView === 'function') {
    try { el.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
    catch (_: any) { /* non-scrolling host */ }
  }
}

function mountShell(): void {
  if (!window.SSHBossCore || typeof window.SSHBossCore.mountAppShell !== 'function') {
    return;
  }
  appShell = window.SSHBossCore.mountAppShell({
    rootElement: $('appShell') || document.body,
    bottomNavElement: $('mobileBottomNav'),
    swipeContainer: document.querySelector('.commander-main'),
    extraKeysElement: $('terminalExtraKeys'),
    paneLabel: pane => t(pane === 'local' ? 'Local' : pane === 'remote' ? 'Remote'
      : pane === 'queue' ? 'Transfer queue' : 'Terminal'),
    extraKeyLabel: label => t(label),
    onPaneChange: pane => {
      if (pane === 'local' || pane === 'remote') {
        focusPane(pane);
        revealMobileSection('.commander-main');
      }
      if (pane === 'queue') {
        switchTab('queue');
        revealMobileSection('.lower-panel');
      }
    },
    /* The Terminal tab is not a pane that can be shown and hidden: it is a
     * button that opens a window, and closing that window leaves the tab
     * selected. Acting only on a *change* of pane therefore made the tab work
     * once and be dead afterwards - which is what "I can't open the terminal"
     * looked like on Android. Every gesture that lands on the terminal (a tap
     * on the tab, a swipe onto it) reports here, including a tap on the tab
     * that is already selected, so the tab opens it as often as it is asked
     * to. A window that is already open is left alone rather than replaced
     * under the person using it. */
    onPaneSelect: pane => {
      if (pane === 'queue') {
        switchTab('queue');
        revealMobileSection('.lower-panel');
        return;
      }
      if (pane === 'local' || pane === 'remote') {
        revealMobileSection('.commander-main');
        return;
      }
      if (pane !== 'terminal') return;
      if ($('terminalModal') && $('terminalModal').classList.contains('open')) return;
      openTerminal();
    },
    onTerminalInput: data => sendTerminalBytes(data),
    onSelectionChange: (selection) => {
      // One selection, two owners: the pane's own Set and the touch shell
      // stay in step, so F5/F8 in a narrow window act on what was tapped.
      state[selection.pane].selection = new Set(selection.names);
      if (state.focusPane !== selection.pane) focusPane(selection.pane);
      renderPane(selection.pane);
    },
  });
  appShell.syncPane(state.focusPane);
}

function populateMobileFileActions() {
  const mobile = document.querySelector('.mobile-file-actions');
  const spine = document.querySelector('.commander-actions');
  if (!mobile || !spine) return;
  mobile.replaceChildren(...Array.from(spine.children, button => button.cloneNode(true)));
}

/* Terminal bytes for the shell's key row. The row is usable before a
 * terminal exists (the Android keyboard can open on the terminal panel), so
 * this reports the missing session instead of throwing into the key handler. */

async function loadRemote(path: any, options: Record<string, any> = {}): Promise<any> {
  const preserveSelection = options.preserveSelection === true;
  const generation = ++remoteListingGeneration;
  const tab = activeTab();
  const requestedTab = tabId();
  const previousEntries = state.remote.entries;
  if (!preserveSelection) {
    state.remote.selection.clear();
    state.remote.entries = [];
    renderPane('remote');
  }
  if (!tab || !tab.connected) {
    state.remote.entries = [];
    renderPane('remote');
    return false;
  }
  const query = path ? '?path=' + encodePath(path) : '';
  const request = () => apiGet('/api/remote/list' + query + (query ? '&' : '?') + 'tab=' + requestedTab);
  const pending = remoteListingQueue.then(request, request);
  remoteListingQueue = pending.then(() => {}, () => {});
  const data = await pending;
  if (generation !== remoteListingGeneration || requestedTab !== tabId()) return false;
  if (!data || !data.success) {
    state.remote.entries = previousEntries;
    void refreshPaneFilter('remote');
    renderPane('remote');
    if (data && data.error) toast(errorMessage(data.error, t('Cannot read the directory.')), true);
    return false;
  }
  state.remote.path = data.path;
  state.remote.entries = listingEntries(data.entries);
  void refreshPaneFilter('remote');
  if (preserveSelection && !state.remote.filter) pruneInvisibleSelection('remote');
  else if (!preserveSelection) state.remote.selection.clear();
  $('remotePathInput').value = data.path;
  renderPane('remote');
  return true;
}

function entrySortTime(entry: any) {
  return SSHBossCore.entrySortTime(entry);
}

function visiblePaneEntries(side: any) {
  const pane = state[side];
  if (!pane || !Array.isArray(pane.entries)) return [];
  const filter = String(pane.filter || '').trim();
  let list = pane.entries.filter((entry: any, index: number) => {
    if (!entry) return false;
    if (!state.showHidden && entry.name && entry.name.startsWith('.') && entry.name !== '..') {
      return false;
    }
    if (filter && (!pane.filterMatches || !pane.filterMatches.has(index))) return false;
    return true;
  });
  if (pane.sortKey) {
    const dirSign = pane.sortDir === 'desc' ? -1 : 1;
    list = list.slice().sort((a: any, b: any) => {
      if (Boolean(a.is_dir) !== Boolean(b.is_dir)) return a.is_dir ? -1 : 1;
      let cmp = 0;
      if (pane.sortKey === 'name') {
        cmp = String(a.name || '').localeCompare(String(b.name || ''), languageTag || undefined, { numeric: true, sensitivity: 'base' });
      } else if (pane.sortKey === 'size') {
        cmp = (Number(a.size) || 0) - (Number(b.size) || 0);
      } else if (pane.sortKey === 'mtime') {
        cmp = entrySortTime(a) - entrySortTime(b);
        if (cmp === 0 && (a.date || b.date)) {
          cmp = String(a.date || '').localeCompare(String(b.date || ''));
        }
      } else if (pane.sortKey === 'rights') {
        cmp = String(a.permissions || '').localeCompare(String(b.permissions || ''));
      }
      if (cmp !== 0) return cmp * dirSign;
      return String(a.name || '').localeCompare(String(b.name || ''), languageTag || undefined, { numeric: true, sensitivity: 'base' });
    });
  }
  return list;
}

function pruneInvisibleSelection(side: any) {
  const pane = state[side];
  if (!pane) return;
  const visibleNames = new Set(visiblePaneEntries(side).map((e: any) => e.name));
  for (const selectedName of Array.from(pane.selection)) {
    if (!visibleNames.has(selectedName)) pane.selection.delete(selectedName);
  }
  if (appShell) appShell.setSelection(side, pane.selection);
}

function togglePaneSort(side: any, key: any) {
  const pane = state[side];
  if (!pane) return;
  if (pane.sortKey === key) {
    pane.sortDir = pane.sortDir === 'asc' ? 'desc' : 'asc';
  } else {
    pane.sortKey = key;
    pane.sortDir = 'asc';
  }
  renderPane(side);
}

async function requestPaneFilterMatches(filter: string, entries: any[]): Promise<Set<number> | null> {
  const result = await apiPost('/api/pane/filter', {
    filter,
    mode: 'auto',
    entries: entries.map(entry => ({ name: String(entry?.name || ''), is_dir: Boolean(entry?.is_dir) })),
  });
  if (!result || !result.success || !Array.isArray(result.matches) || result.matches.length !== entries.length) {
    toast(errorMessage(result?.error, t('Cannot apply the file filter.')), true);
    return null;
  }
  const matches = new Set<number>();
  result.matches.forEach((matched: any, index: number) => { if (matched) matches.add(index); });
  return matches;
}

async function refreshPaneFilter(side: string): Promise<void> {
  const pane = state[side];
  const filter = String(pane?.filter || '').trim();
  if (!pane || !filter) {
    if (pane) pane.filterMatches = null;
    return;
  }
  const entries = pane.entries;
  pane.filterMatches = new Set();
  const matches = await requestPaneFilterMatches(filter, entries);
  if (state[side] !== pane || pane.filter !== filter || pane.entries !== entries) return;
  pane.filterMatches = matches || new Set();
  pruneInvisibleSelection(side);
  renderPane(side);
}

function setPaneFilter(side: string, value: string): Promise<void> {
  const pane = state[side];
  if (!pane) return Promise.resolve();
  pane.filter = String(value || '');
  pane.filterMatches = null;
  const pending = refreshPaneFilter(side);
  renderPane(side);
  return pending;
}

function clearPaneFilter(side: string): void {
  const input = $(side + 'FilterInput');
  if (input) input.value = '';
  void setPaneFilter(side, '');
}

function updateHiddenFilesMenuLabel() {
  const labelText = state.showHidden ? t('Hide hidden files') : t('Show hidden files');
  const lbl = $('hiddenFilesMenuLabel');
  if (lbl) lbl.textContent = labelText;
  const tbBtn = $('hiddenFilesToolbarBtn');
  if (tbBtn) {
    tbBtn.classList.toggle('active', Boolean(state.showHidden));
    tbBtn.title = labelText;
    tbBtn.setAttribute('aria-pressed', state.showHidden ? 'true' : 'false');
  }
}

function toggleHiddenFiles(): void {
  state.showHidden = !state.showHidden;
  try { localStorage.setItem('sshboss-show-hidden', state.showHidden ? '1' : '0'); }
  catch (_: any) { /* non-persistent run */ }
  updateHiddenFilesMenuLabel();
  pruneInvisibleSelection('local');
  pruneInvisibleSelection('remote');
  renderPane('local');
  renderPane('remote');
}

let quickPortProtocol = 'sftp';
let quickSessionsRequested = false;

function quickProtocolChanged() {
  const protoEl = $('quickProtocol');
  const portEl = $('quickPort');
  if (!protoEl || !portEl) return;
  const nextProto = protoEl.value || 'sftp';
  const currentPort = parseInt(portEl.value, 10);
  if (!currentPort || currentPort === defaultPort(quickPortProtocol)) {
    portEl.value = defaultPort(nextProto);
  }
  quickPortProtocol = nextProto;
}

async function quickConnectSavedSite(siteName: string): Promise<void> {
  const site = (state.sessions || []).find((s: any) => s && s.name === siteName);
  if (!site) return;
  fillSiteForm(site);
  await connectFromSiteManager(false);
}

async function quickConnectFromPane() {
  const rawHost = (($('quickHost') && $('quickHost').value) || '').trim();
  if (!rawHost) {
    toast(t('A host name is required.'), true);
    if ($('quickHost')) $('quickHost').focus();
    return;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawHost)) {
    if ($('pasteSessionUrlInput')) {
      $('pasteSessionUrlInput').value = rawHost;
      await connectPastedSessionUrl();
      return;
    }
  }
  newSite();
  const proto = ($('quickProtocol') && $('quickProtocol').value) || 'sftp';
  $('siteProtocol').value = proto;
  siteProtocolChanged();
  const portValue = (($('quickPort') && $('quickPort').value) || '').trim();
  $('siteHost').value = rawHost;
  $('sitePort').value = portValue || String(defaultPort(proto));
  const userVal = (($('quickUser') && $('quickUser').value) || '').trim();
  if (userVal) $('siteUser').value = userVal;
  const passVal = ($('quickPass') && $('quickPass').value) || '';
  $('sitePass').value = passVal;
  $('siteRemember').checked = false;
  await connectFromSiteManager(false);
}

function renderRemoteEmptyHub() {
  const hub = $('remoteEmptyHub');
  const tbl = $('remoteFileTable');
  if (!hub) return;
  const disconnected = !activeTab() || !activeTab().connected;
  hub.hidden = !disconnected;
  if (tbl) tbl.hidden = disconnected;
  if (!disconnected) return;
  if (!quickSessionsRequested && (!Array.isArray(state.sessions) || !state.sessions.length)) {
    quickSessionsRequested = true;
    void loadSessions();
  }
  const wrap = $('quickConnectSitesWrap');
  const grid = $('quickConnectSites');
  if (!wrap || !grid) return;
  const sites = Array.isArray(state.sessions) ? state.sessions.slice() : [];
  sites.sort((a: any, b: any) => (Number(b.last_used) || 0) - (Number(a.last_used) || 0));
  const topSites = sites.slice(0, 6);
  wrap.hidden = topSites.length === 0;
  grid.innerHTML = '';
  for (const site of topSites) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'quick-site-card';
    const proto = String(site.protocol || 'sftp').toUpperCase();
    const target = site.protocol === 'local'
      ? (site.other_local_dir || site.local_dir || '')
      : ((site.username ? site.username + '@' : '') + (site.host || ''));
    const swatchHtml = /^#[0-9a-f]{6}$/i.test(site.color || '')
      ? '<span class="site-color-swatch" style="background:' + escapeHtml(site.color) + '"></span>'
      : '';
    btn.innerHTML =
      '<div class="quick-site-top">' + swatchHtml +
      '<strong class="quick-site-name">' + escapeHtml(site.name || '') + '</strong>' +
      '<span class="pane-proto-badge">' + escapeHtml(proto) + '</span></div>' +
      '<div class="quick-site-sub">' + escapeHtml(target) + '</div>';
    btn.addEventListener('click', () => { void quickConnectSavedSite(site.name); });
    grid.appendChild(btn);
  }
}

function updateSortHeaders(side: any) {
  const pane = state[side];
  const paneEl = $(side + 'Pane');
  if (!pane || !paneEl) return;
  paneEl.querySelectorAll('thead th[data-sort-col]').forEach((th: any) => {
    const col = th.getAttribute('data-sort-col');
    if (pane.sortKey === col) {
      th.setAttribute('aria-sort', pane.sortDir === 'desc' ? 'descending' : 'ascending');
      th.dataset.sortIndicator = pane.sortDir === 'desc' ? '▼' : '▲';
    } else {
      th.setAttribute('aria-sort', 'none');
      th.dataset.sortIndicator = '';
    }
  });
}

function renderPane(side: string): void {
  const pane = state[side];
  const tbody = $(side + 'FileList');
  tbody.innerHTML = '';
  updateSortHeaders(side);
  const entries = visiblePaneEntries(side);
  let selected = 0;
  for (const entry of entries) {
    const row = document.createElement('tr');
    row.setAttribute('role', 'row');
    // The touch shell addresses rows by the name the pane selection uses,
    // so a long-press, touch selection and the desktop click path all
    // operate on one set of names instead of three.
    row.dataset.name = entry.name;
    row.setAttribute('aria-selected', pane.selection.has(entry.name) ? 'true' : 'false');
    if (pane.selection.has(entry.name)) {
      row.className = 'selected';
      selected++;
    }
    const isLink = isSymlinkEntry(entry);
    const isBroken = isBrokenEntry(entry);
    const icon = isLink ? '🔗' : (entry.is_dir ? '📁' : '📄');
    // A broken link is still an entry: it is on disk, it takes a name,
    // and the panel is the only place the user can remove it from.
    const label = escapeHtml(entry.name) +
      (isLink ? escapeHtml(entry.link_target ? ' \u2192 ' + entry.link_target : '') : '') +
      (isBroken ? ' ' + escapeHtml(t('(broken link)')) : '');
    if (isBroken) row.classList.add('broken-link');
    row.innerHTML =
      '<td title="' + escapeHtml(entry.name) + '">' + icon + ' ' + label + '</td>' +
      '<td>' + (entry.is_dir ? '&lt;DIR&gt;' : formatBytes(entry.size)) + '</td>' +
      '<td>' + escapeHtml(formatEntryDate(entry)) + '</td>' +
      '<td>' + escapeHtml(entry.permissions || '') + '</td>';
    row.addEventListener('click', (event) => selectEntry(side, entry, event));
    row.addEventListener('dblclick', () => { void openEntry(side, entry); });
    // The packaged desktop window swallows HTML5 drags (its native
    // handler reports OS drops to the page instead), which left a row
    // with only `draggable` draggable in a browser but dead in the app.
    // Pointer events reach the page on every host, so the pane-to-pane
    // drag is driven by them; the HTML5 handlers stay for the browser
    // only through beginDrag/dropOnPane below.
    row.addEventListener('pointerdown', (event) => rowPointerDragStart(side, entry, event));
    tbody.appendChild(row);
  }
  if (appShell) appShell.refreshRows(side, tbody);
  const size = entries.reduce((sum: any, entry: any) => sum + (entry.is_dir ? 0 : (entry.size || 0)), 0);
  $(side + 'Summary').textContent = tn("{count} item, {size}{selection}", "{count} items, {size}{selection}", entries.length, {size: formatBytes(size), selection: selected ? t(', {count} selected', {count: selected}) : ''});
  const isDisconnectedRemote = side === 'remote' && (!activeTab() || !activeTab().connected);
  if (isDisconnectedRemote) {
    $('remoteSummary').textContent = t("Not connected");
  }
  if (side === 'remote') renderRemoteEmptyHub();
  const emptyBox = $(side === 'local' ? 'localEmptyState' : 'remoteDirEmptyState');
  const emptyText = $(side + 'EmptyStateText');
  const clearBtn = $(side + 'ClearFilterBtn');
  if (emptyBox) {
    const showDirEmpty = !isDisconnectedRemote && entries.length === 0;
    emptyBox.hidden = !showDirEmpty;
    if (showDirEmpty) {
      const hasFilter = Boolean(String(pane.filter || '').trim());
      if (emptyText) emptyText.textContent = hasFilter ? t('No items match the current filter.') : t('Empty directory');
      if (clearBtn) clearBtn.hidden = !hasFilter;
    }
  }
}

function selectEntry(side: any, entry: any, event?: any) {
  const pane = state[side];
  // A plain click is the same act as a tap: the touch shell follows it, so
  // the touch shell does not retain a selection the pane no longer has.
  if (appShell && !(event && (event.ctrlKey || event.metaKey || event.shiftKey))) {
    appShell.setSelection(side, [entry.name]);
  }
  if (event && (event.ctrlKey || event.metaKey)) {
    if (pane.selection.has(entry.name)) pane.selection.delete(entry.name);
    else pane.selection.add(entry.name);
  } else if (event && event.shiftKey && pane.lastClicked) {
    const names = visiblePaneEntries(side).map((item: any) => item.name);
    const from = names.indexOf(pane.lastClicked);
    const to = names.indexOf(entry.name);
    if (from >= 0 && to >= 0) {
      pane.selection.clear();
      for (let i = Math.min(from, to); i <= Math.max(from, to); i++) {
        pane.selection.add(names[i]);
      }
    }
  } else {
    pane.selection.clear();
    pane.selection.add(entry.name);
  }
  pane.lastClicked = entry.name;
  renderPane(side);
}

function selectedNames(side: string): string[] {
  return Array.from(state[side].selection);
}

async function loadPane(side: any, path: any) {
  return side === 'local' ? loadLocal(path) : loadRemote(path);
}

/*
 * Synchronized browsing: both panes move as one. The counterpart is
 * loaded first, and the pane the user acted on only follows when it
 * exists there - otherwise both stay where they were, which is what
 * SSHBoss does instead of leaving the pair at different depths.
 */
async function navigateSync(side: any, targetOfSide: any) {
  const other = side === 'local' ? 'remote' : 'local';
  const otherCurrent = state[other].path;
  const otherUsesLocal = other === 'local' ||
    Boolean(activeTab() && activeTab().is_local) ||
    isSafPath(otherCurrent);
  if (targetOfSide.name === '..' && isSafPath(otherCurrent) && safAtTreeRoot(otherCurrent)) {
    toast(t("Folder \"{name}\" does not exist on the {side} side.", {name: targetOfSide.name, side: sideLabel(other)}), true);
    return false;
  }
  const otherPath = targetOfSide.name === '..' ?
    (otherUsesLocal ? localParentPath(otherCurrent) : parentPath(otherCurrent)) :
    joinPath(otherCurrent, targetOfSide.name);
  const otherBefore = state[other].path;
  const otherOk = await loadPane(other, otherPath);
  if (!otherOk) {
    toast(t("Folder \"{name}\" does not exist on the {side} side.", {name: targetOfSide.name, side: sideLabel(other)}), true);
    return false;
  }
  const ownOk = await loadPane(side, targetOfSide.path);
  if (!ownOk) {
    /* The counterpart moved and ours vanished under us: put the other
     * pane back so the pair never diverges. */
    await loadPane(other, otherBefore);
    return false;
  }
  return true;
}

async function openEntry(side: any, entry: any) {
  if (entry.is_dir) {
    const path = joinPath(state[side].path, entry.name, side === 'remote');
    if (state.syncBrowse && side === 'local' && isSafPath(path)) {
      /* A granted Android folder has no counterpart on the remote server,
       * so synchronized browsing has nothing to move: open it alone rather
       * than reporting that the remote side is missing. */
      await loadLocal(path);
    } else if (state.syncBrowse) {
      await navigateSync(side, { name: entry.name, path: path });
    } else if (side === 'local') {
      await loadLocal(path);
    } else {
      await loadRemote(path);
    }
  } else {
    await openEditor(joinPath(state[side].path, entry.name, side === 'remote'), side);
  }
}

async function goUp(side: any) {
  const currentPath = state[side].path;
  const usesLocalPaths = side === 'local' || Boolean(activeTab() && activeTab().is_local) || isSafPath(currentPath);
  if (isSafPath(currentPath) && safAtTreeRoot(currentPath)) {
    // Already at the granted folder: Android has nothing above it that the
    // app may read, so the button does nothing instead of navigating away.
    return;
  }
  const path = usesLocalPaths ? localParentPath(currentPath) : parentPath(currentPath);
  if (state.syncBrowse) {
    await navigateSync(side, { name: '..', path: path });
  } else if (side === 'local') {
    loadLocal(path);
  } else {
    loadRemote(path);
  }
}

function toggleSyncBrowse() {
  state.syncBrowse = !state.syncBrowse;
  try {
    localStorage.setItem('sshboss-sync-browse', state.syncBrowse ? '1' : '0');
  } catch (error: any) { /* private mode: the flag still holds for this run */ }
  const button = $('syncBrowseBtn');
  if (button) {
    button.classList.toggle('active', state.syncBrowse);
    button.title = state.syncBrowse ?
      t("Synchronized browsing is on: the other pane follows your directory changes") :
      t("Synchronized browsing is off: each pane browses on its own");
  }
  toast(state.syncBrowse ?
    t("Synchronized browsing on.") :
    t("Synchronized browsing off."));
}

/* ------------------------------------------------------------------ *
 * Drag and drop between the panes                                    *
 * ------------------------------------------------------------------ */

function beginDrag(side: any, entry: any, event: any) {
  /* Dragging an entry that is not part of the selection takes just
   * that entry, like clicking first would. */
  const pane = state[side];
  if (!pane.selection.has(entry.name)) {
    pane.selection.clear();
    pane.selection.add(entry.name);
    renderPane(side);
  }
  const payload = JSON.stringify({ side: side, names: selectedNames(side) });
  state.dragSide = side;
  if (event && event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'copyMove';
    event.dataTransfer.setData('text/plain', payload);
  }
}

function endDrag() {
  state.dragSide = null;
  document.querySelectorAll('.pane.drop-target').forEach(
    (pane) => pane.classList.remove('drop-target'));
}

/* ---- Pointer-driven drag between the panes ------------------------
 * The desktop window consumes HTML5 drag-and-drop, so a draggable row
 * never started one there. Pointer events are delivered on every host,
 * so the local-to-remote drag is built on them: hold the mouse on a
 * row, move past a small threshold, and drop it on the other panel.
 * A drop reuses the same transfer call as the HTML5 drop and the F5
 * button, so files and folders behave exactly alike and the backend
 * walks directory trees as it does for the other routes. Touch keeps
 * the shell's long-press selection, and an
 * operating-system drop onto the window keeps the native path. */
const POINTER_DRAG_THRESHOLD = 6;
let pointerDrag: any = null;
let pointerDragGhost: any = null;

function rowPointerDragStart(side: any, entry: any, event: any) {
  if (event.button !== undefined && event.button !== 0) return;
  // A finger dragging a row would fight the panel's scrolling and the
  // shell's long-press selection, so the drag is a mouse or pen gesture.
  if (event.pointerType && event.pointerType !== 'mouse' && event.pointerType !== 'pen') return;
  pointerDrag = {
    side: side, entry: entry,
    startX: event.clientX || 0, startY: event.clientY || 0,
    active: false, names: []
  };
  document.addEventListener('pointermove', rowPointerDragMove, { passive: false });
  document.addEventListener('pointerup', rowPointerDragEnd);
  document.addEventListener('pointercancel', rowPointerDragCancel);
  document.addEventListener('keydown', rowPointerDragKey, true);
}

/* Where the pointer is, as a pane name. The event target answers in a
 * real window and in the jsdom tests; elementFromPoint answers when the
 * pointer is over a gap in the page. */
function pointerPaneAt(event: any) {
  let target = event.target;
  if (target && target.nodeType === 3) target = target.parentElement;
  if (target && target.closest) {
    const pane = target.closest('.pane[data-shell-pane]');
    if (pane) return pane.getAttribute('data-shell-pane');
  }
  if (typeof document.elementFromPoint === 'function') {
    try {
      const found = document.elementFromPoint(event.clientX, event.clientY);
      if (found && found.closest) {
        const pane = found.closest('.pane[data-shell-pane]');
        if (pane) return pane.getAttribute('data-shell-pane');
      }
    } catch (error: any) { /* no element under the pointer */ }
  }
  return null;
}

function highlightPointerPane(side: any) {
  document.querySelectorAll('.pane.drop-target').forEach(
    (pane) => pane.classList.remove('drop-target'));
  if (!side) return;
  const pane = $(side + 'Pane');
  if (pane) pane.classList.add('drop-target');
}

function movePointerDragGhost(event: any) {
  if (!pointerDragGhost) return;
  pointerDragGhost.style.left = ((event.clientX || 0) + 14) + 'px';
  pointerDragGhost.style.top = ((event.clientY || 0) + 12) + 'px';
}

function rowPointerDragMove(event: any) {
  if (!pointerDrag) return;
  const dx = (event.clientX || 0) - pointerDrag.startX;
  const dy = (event.clientY || 0) - pointerDrag.startY;
  if (!pointerDrag.active) {
    if (dx * dx + dy * dy < POINTER_DRAG_THRESHOLD * POINTER_DRAG_THRESHOLD) return;
    const pane = state[pointerDrag.side];
    if (!pane.selection.has(pointerDrag.entry.name)) {
      pane.selection.clear();
      pane.selection.add(pointerDrag.entry.name);
      renderPane(pointerDrag.side);
    }
    pointerDrag.active = true;
    pointerDrag.names = selectedNames(pointerDrag.side);
    state.dragSide = pointerDrag.side;
    const chosen = new Set(pointerDrag.names);
    const hasFolder = pane.entries.some((e: any) => chosen.has(e.name) && e.is_dir);
    pointerDragGhost = document.createElement('div');
    pointerDragGhost.className = 'pane-drag-ghost';
    pointerDragGhost.textContent = (hasFolder ? '\u{1F4C1}' : '\u{1F4C4}') +
      (pointerDrag.names.length > 1 ? ' \u00D7' + pointerDrag.names.length + '  ' : '  ') +
      pointerDrag.names[0];
    document.body.appendChild(pointerDragGhost);
    document.body.classList.add('pane-drag-active');
  }
  // Hold the page still under the drag: no text selection, no scroll.
  event.preventDefault();
  movePointerDragGhost(event);
  const target = pointerPaneAt(event);
  highlightPointerPane(target && target !== pointerDrag.side ? target : null);
}

function endPointerDragListeners() {
  document.removeEventListener('pointermove', rowPointerDragMove);
  document.removeEventListener('pointerup', rowPointerDragEnd);
  document.removeEventListener('pointercancel', rowPointerDragCancel);
  document.removeEventListener('keydown', rowPointerDragKey, true);
  if (pointerDragGhost) { pointerDragGhost.remove(); pointerDragGhost = null; }
  document.body.classList.remove('pane-drag-active');
  highlightPointerPane(null);
  state.dragSide = null;
}

async function rowPointerDragEnd(event: any) {
  if (!pointerDrag) return;
  const side = pointerDrag.side;
  const names = pointerDrag.names.slice();
  const active = pointerDrag.active;
  const target = active ? pointerPaneAt(event) : null;
  endPointerDragListeners();
  pointerDrag = null;
  if (!active) return;
  if (target === side) {
    toast(t("Dropping onto the same pane does nothing - drop it on the {side} side to transfer.", {side: sideLabel(side === 'local' ? 'remote' : 'local')}), true);
    return;
  }
  if (!target) return;
  state[side].selection = new Set(names);
  await transfer(side === 'local' ? 'upload' : 'download', names);
}

function rowPointerDragCancel() {
  if (!pointerDrag) return;
  endPointerDragListeners();
  pointerDrag = null;
}

function rowPointerDragKey(event: any) {
  if (event.key !== 'Escape') return;
  event.preventDefault();
  rowPointerDragCancel();
}

function dragOverPane(side: any, event: any) {
  if (!event) return;
  const transfer = event.dataTransfer;
  const externalFiles = transfer &&
    ((transfer.files && transfer.files.length > 0) ||
     (transfer.types && Array.from(transfer.types).indexOf('Files') >= 0) ||
     (transfer.items && Array.from(transfer.items).some((item: any) => item.kind === 'file')));
  if (externalFiles) {
    event.preventDefault();
    if (transfer) transfer.dropEffect = 'copy';
    const pane = $(side + 'Pane');
    if (pane) pane.classList.add('drop-target');
    return;
  }
  if (!state.dragSide || state.dragSide === side) return;
  event.preventDefault();
  if (transfer) transfer.dropEffect = 'copy';
  const pane = $(side + 'Pane');
  if (pane) pane.classList.add('drop-target');
}

function dragLeavePane(side: any, event: any) {
  if (event && event.relatedTarget) {
    const pane = $(side + 'Pane');
    if (pane && pane.contains(event.relatedTarget)) return;
  }
  const pane = $(side + 'Pane');
  if (pane) pane.classList.remove('drop-target');
}

const MAX_DROP_ENTRIES = 1000;
const MAX_DROP_DEPTH = 32;

/* A desktop folder is not a File. Chromium exposes its children through
 * FileSystemEntry or FileSystemHandle; readEntries may return only a batch
 * at a time, so keep reading until it returns an empty batch. Enumerate
 * before queuing anything to avoid a partly uploaded, unreadable tree. */
async function collectDesktopDrop(transfer: any) {
  const entries: any[] = [];
  function add(kind: any, path: any, file?: any) {
    if (entries.length >= MAX_DROP_ENTRIES) {
      throw new Error(t("The drop has more than {count} entries.", {count: MAX_DROP_ENTRIES}));
    }
    const names = path.split('/');
    if (names.length > MAX_DROP_DEPTH || names.some((name: any) =>
        !name || name === '.' || name === '..' || name.includes('\\') ||
        /[\x00-\x1f\x7f]/.test(name)) ||
        (file && file.name !== names[names.length - 1])) {
      throw new Error(t("A dropped item has an invalid relative path."));
    }
    entries.push({ kind, path, file });
  }
  async function walkEntry(entry: any, prefix: any, depth: any) {
    if (depth > MAX_DROP_DEPTH) throw new Error(t("The folder is too deeply nested."));
    const path = prefix ? prefix + '/' + entry.name : entry.name;
    if (entry.isDirectory) {
      add('directory', path);
      const reader = entry.createReader();
      while (true) {
        const batch: any = await new Promise((resolve, reject) =>
          reader.readEntries(resolve, reject));
        if (!batch.length) break;
        for (const child of batch) await walkEntry(child, path, depth + 1);
      }
    } else if (entry.isFile) {
      const file: any = await new Promise((resolve, reject) => entry.file(resolve, reject));
      add('file', path, file);
    }
  }
  async function walkHandle(handle: any, prefix: any, depth: any) {
    if (depth > MAX_DROP_DEPTH) throw new Error(t("The folder is too deeply nested."));
    const path = prefix ? prefix + '/' + handle.name : handle.name;
    if (handle.kind === 'directory') {
      add('directory', path);
      for await (const child of handle.values()) {
        await walkHandle(child, path, depth + 1);
      }
    } else if (handle.kind === 'file') {
      add('file', path, await handle.getFile());
    }
  }
  const items = Array.from(transfer.items || []).filter((item: any) => item.kind === 'file');
  if (items.length) {
    /* Snapshot every item during the drop event: browser permissions for
     * getAsFileSystemHandle/getAsFile may expire after the first await. */
    const snapshots = items.map((item: any) => {
      const entry = item.webkitGetAsEntry && item.webkitGetAsEntry();
      return { entry,
        handle: !entry && item.getAsFileSystemHandle ?
          item.getAsFileSystemHandle() : null,
        file: !entry && item.getAsFile ? item.getAsFile() : null };
    });
    for (const item of snapshots) {
      if (item.entry) await walkEntry(item.entry, '', 1);
      else {
        const handle = item.handle && await item.handle;
        if (handle) await walkHandle(handle, '', 1);
        else if (item.file) {
          add('file', item.file.webkitRelativePath || item.file.name, item.file);
        }
      }
    }
  } else {
    for (const file of Array.from(transfer.files || []) as any[]) {
      add('file', file.webkitRelativePath || file.name, file);
    }
  }
  return entries;
}

/* A dropped file is one request in every app. The browser can post the File
 * as raw bytes, but the native IPC call carries JSON, so the page reads the
 * file once and sends the same base64 body on both transports: one endpoint,
 * one set of rules, no second upload path that only one app has. */
function readDroppedFile(file: any) {
  return SSHBossCore.readFileAsBase64(file, t('The file could not be read.'));
}

async function queueDesktopFile(file: any, relativePath: any) {
  return queueWithOverwriteDecision('/api/transfer/drop', {
    tab: tabId(),
    remote_dir: state.remote.path,
    name: file.name,
    relative_path: relativePath,
    data_base64: await readDroppedFile(file)
  });
}

async function saveLocalDesktopFile(file: any, relativePath: any) {
  return queueWithOverwriteDecision('/api/local/drop', {
    tab: tabId(),
    local_dir: state.local.path,
    name: file.name,
    relative_path: relativePath,
    data_base64: await readDroppedFile(file)
  });
}

async function dropOnPane(side: any, event: any) {
  if (event) event.preventDefault();
  endDrag();
  if (!event || !event.dataTransfer) return;
  const dataTransfer = event.dataTransfer;
  const externalFileDrop =
    (dataTransfer.types && Array.from(dataTransfer.types).includes('Files')) ||
    (dataTransfer.files && dataTransfer.files.length > 0) ||
    (dataTransfer.items && Array.from(dataTransfer.items).some((item: any) => item.kind === 'file'));
  if (externalFileDrop) {
    let entries;
    try {
      entries = await collectDesktopDrop(dataTransfer);
    } catch (error: any) {
      toast(t("Cannot read the dropped folder: {error}", {error: String(error)}), true);
      return;
    }
    if (!entries.length) {
      toast(t("This browser did not expose the dropped files or folder contents."), true);
      return;
    }
    if (side === 'local') {
      let saved = 0, failed = 0, waiting = 0;
      for (const entry of entries) {
        const result = entry.kind === 'directory' ?
          await queueWithOverwriteDecision('/api/local/drop-dir', {
            tab: tabId(), local_dir: state.local.path,
            relative_path: entry.path
          }) : await saveLocalDesktopFile(entry.file, entry.path);
        if (result && result.pending_conflict_operation) waiting++;
        else if (result && result.success) saved++;
        else failed++;
      }
      if (saved) toast(tn("Saved {count} desktop item to local directory.", "Saved {count} desktop items to local directory.", saved));
      if (waiting) { toast(t("Waiting for overwrite decision in the queue.")); switchTab('queue'); refreshQueue(); }
      if (failed) toast(tn("{count} desktop item refused.", "{count} desktop items refused.", failed), true);
      await loadLocal(state.local.path);
      return;
    }
    let queued = 0, failed = 0, waiting = 0;
    /* The queue processes tasks in order. Create directories even when
     * empty; a file task also creates its parents so retry works alone. */
    for (const entry of entries) {
      const result = entry.kind === 'directory' ?
        await queueWithOverwriteDecision('/api/transfer/drop-dir', {
          tab: tabId(), remote_dir: state.remote.path,
          relative_path: entry.path
        }) : await queueDesktopFile(entry.file, entry.path);
      if (result && result.pending_conflict_operation) waiting++;
      else if (result && result.success) queued++;
      else failed++;
    }
    if (waiting) { toast(t("Waiting for overwrite decision in the queue.")); switchTab('queue'); }
    if (queued) {
      const dropTab = activeTab();
      toast(dropTab && dropTab.is_local
        ? tn("Saved {count} desktop item to local directory.", "Saved {count} desktop items to local directory.", queued)
        : tn("Queued {count} desktop item for upload.", "Queued {count} desktop items for upload.", queued));
    }
    if (failed) toast(tn("{count} desktop item refused.", "{count} desktop items refused.", failed), true);
    if (activeTab() && activeTab().is_local) await loadRemote(state.remote.path);
    refreshQueue();
    return;
  }
  let payload = null;
  try {
    payload = JSON.parse(event.dataTransfer.getData('text/plain') || 'null');
  } catch (error: any) { payload = null; }
  if (!payload || !payload.names || !payload.names.length) return;
  if (payload.side === side) {
    toast(t("Dropping onto the same pane does nothing - drop it on the {side} side to transfer.", {side: sideLabel(side === 'local' ? 'remote' : 'local')}), true);
    return;
  }
  /* The queue endpoint takes explicit names; use the dragged ones. */
  state[payload.side].selection = new Set(payload.names);
  await transfer(payload.side === 'local' ? 'upload' : 'download',
    payload.names);
}

/* Page adapter for the typed, shared approval loop. The page contributes
 * only its current confirm dialog and translator; retry policy lives in
 * `ui/src/platform/drop-approvals.ts`. */
async function applyDropApprovals(send: any, options: any) {
  const apply = window.SSHBossCore && window.SSHBossCore.applyDropApprovals;
  if (typeof apply !== 'function') throw new Error('Shared drop approval logic is unavailable.');
  return apply(send, Object.assign({}, options || {}, {
    confirm: (message: any) => confirm(message),
    t,
  }));
}

/* Native-drop decisions run in the shared typed controller. The page wires
 * its live state, pane hit-test and feedback methods as dependencies. */
function listenForNativeDrops() {
  const core = window.SSHBossCore;
  const subscribe = core && core.subscribeNativeFileDrops;
  const createController = core && core.createNativeDropController;
  if (typeof subscribe !== 'function' || typeof createController !== 'function') return;
  const controller = createController({
    transport: () => window.SSHBossTransport,
    state: () => state,
    activeTab,
    tabId,
    devicePixelRatio: () => window.devicePixelRatio,
    paneAt: pointerPaneAt,
    autoOverwrite: () => !!preferences && preferences.confirm_overwrite === false,
    confirm: (message: any) => confirm(message),
    t,
    tn,
    toast,
    switchToQueue: () => switchTab('queue'),
    refreshQueue,
    refreshPanes,
  });
  subscribe(hostCaps(), controller.handle);
}

function bindModalCloseActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindModalCloseActions;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, modalId => closeModal(modalId));
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindMenuToggleActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindMenuToggleActions;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, (menuId, trigger) => toggleMenu(menuId, trigger));
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindMenuItemActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindMenuItemActions;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'new-session': () => menuAction(openSiteManager),
    'new-local-tab': () => menuAction(openNewLocalTabPrompt),
    'reconnect-session': () => menuAction(reconnectTab),
    'disconnect-session': () => menuAction(disconnectActiveTab),
    'save-workspace': () => menuAction(saveWorkspacePrompt),
    'manage-workspaces': () => menuAction(openWorkspaces),
    'create-session-url': () => menuAction(openSessionUrl),
    'open-session-url': () => menuAction(openPasteSessionUrl),
    'import-sessions': () => menuAction(openImportSessions),
    'local-go-to-directory': () => menuAction(() => $('localPathInput').focus()),
    'local-parent-directory': () => menuAction(() => goUp('local')),
    'local-refresh': () => menuAction(() => loadLocal(state.local.path)),
    'local-new-file': () => menuAction(() => newFilePrompt('local')),
    'local-new-directory': () => menuAction(() => newFolderPrompt('local')),
    'local-rename': () => menuAction(() => renamePrompt('local')),
    'local-duplicate': () => menuAction(() => promptDuplicate('local')),
    'local-properties': () => menuAction(() => permissionsPrompt('local')),
    'local-create-link': () => menuAction(() => promptLink('local')),
    'local-delete': () => menuAction(() => deletePrompt('local')),
    'local-add-bookmark': () => menuAction(() => addBookmark('local')),
    'local-open-bookmarks': () => menuAction(() => openBookmarks('local')),
    'remote-go-to-directory': () => menuAction(() => $('remotePathInput').focus()),
    'remote-parent-directory': () => menuAction(() => goUp('remote')),
    'remote-refresh': () => menuAction(() => loadRemote(state.remote.path)),
    'remote-new-file': () => menuAction(() => newFilePrompt('remote')),
    'remote-new-directory': () => menuAction(() => newFolderPrompt('remote')),
    'remote-edit': () => menuAction(() => editSelected('remote')),
    'remote-rename': () => menuAction(() => renamePrompt('remote')),
    'remote-duplicate': () => menuAction(() => promptDuplicate('remote')),
    'remote-properties': () => menuAction(() => permissionsPrompt('remote')),
    'remote-create-link': () => menuAction(() => promptLink('remote')),
    'remote-delete': () => menuAction(() => deletePrompt('remote')),
    'remote-add-bookmark': () => menuAction(() => addBookmark('remote')),
    'remote-open-bookmarks': () => menuAction(() => openBookmarks('remote')),
    'remote-copy-to-server': () => menuAction(openRemoteTransfer),
    'open-s3-versions': () => menuAction(openS3Versions),
    'open-webdav-tools': () => menuAction(openDavTools),
    'view-selection': () => menuAction(viewSelected),
    'edit-selection': () => menuAction(editSelected),
    'copy-to-other-pane': () => menuAction(copyToOtherPane),
    'move-to-other-pane': () => menuAction(moveToOtherPane),
    'share-selection': () => menuAction(shareSelectedFiles),
    'focused-new-file': () => menuAction(() => newFilePrompt(state.focusPane)),
    'focused-new-directory': () => menuAction(() => newFolderPrompt(state.focusPane)),
    'focused-rename': () => menuAction(() => renamePrompt(state.focusPane)),
    'focused-duplicate': () => menuAction(() => promptDuplicate(state.focusPane)),
    'focused-delete': () => menuAction(() => deletePrompt(state.focusPane)),
    'focused-properties': () => menuAction(() => permissionsPrompt(state.focusPane)),
    'open-properties': () => menuAction(openProperties),
    'calculate-checksum': () => menuAction(openChecksum),
    'select-all': () => menuAction(selectAllInFocusedPane),
    'clear-selection': () => menuAction(clearFocusedSelection),
    'invert-selection': () => menuAction(invertFocusedSelection),
    'select-by-mask': () => menuAction(() => selectByMaskPrompt(true)),
    'unselect-by-mask': () => menuAction(() => selectByMaskPrompt(false)),
    'compare-directories': () => menuAction(compareDirectories),
    'compare-directories-options': () => menuAction(openCompareDirectoriesModal),
    'synchronize-directories': () => menuAction(openSynchronize),
    'keep-directory-up-to-date': () => menuAction(openKeepUpToDate),
    'find-files': () => menuAction(openSearch),
    'custom-commands': () => menuAction(openCustomCommands),
    'open-terminal': () => menuAction(openTerminal),
    'open-mosh-terminal': () => menuAction(() => openTerminal(null, false, null, {mosh: true})),
    'open-command-console': () => menuAction(() => switchTab('cli')),
    'open-server-monitor': () => menuAction(openServerMonitor),
    'open-remote-desktop': () => menuAction(openRemoteDesktop),
    'copy-on-server': () => menuAction(promptRemoteCopy),
    'install-public-key': () => menuAction(promptCopyId),
    'install-vault-key': () => menuAction(openInstallVaultKey),
    'toggle-single-panel': () => menuAction(toggleExplorerMode),
    'toggle-synchronized-browsing': () => menuAction(toggleSyncBrowse),
    'toggle-hidden-files': () => menuAction(toggleHiddenFiles),
    'toggle-bottom-panel': () => menuAction(toggleLowerPanel),
    'toggle-theme': () => menuAction(toggleTheme),
    'cycle-ui-scale': () => menuAction(cycleUiScale),
    'open-transfer-queue': () => menuAction(() => switchTab('queue')),
    'open-logs': () => menuAction(() => switchTab('log')),
    'open-xml-log': () => menuAction(openXmlLogViewer),
    'open-transfer-settings': () => menuAction(openTransferSettings),
    'open-preferences': () => menuAction(openPreferences),
    'open-host-keys': () => menuAction(openHostKeysManager),
    'open-backup-restore': () => menuAction(openFullBackup),
    'change-vault-password': () => menuAction(openVaultPasswordChange),
    'inspect-vault-recovery': () => menuAction(openVaultStageRecovery),
    'open-cleanup': () => menuAction(openCleanup),
    'lock-local-vault': () => menuAction(lockLocalVault),
    'open-help': () => menuAction(showHelp),
    'open-terminal-help': () => menuAction(showTerminalCopyHelp),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindCommanderPaneSortEvents() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindPaneSortEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, (side, column) => togglePaneSort(side, column));
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindCommanderEnterActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindCommanderEnterActions;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    localPath: () => { void loadLocal($('localPathInput').value); },
    remotePath: () => { void loadRemote($('remotePathInput').value); },
    quickConnect: () => { void window.quickConnectFromPane(); },
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindRemoteDesktopSelectionInputs() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindRemoteDesktopSelectionInputs;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, () => window.remoteDesktopSelectionChanged());
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindRemoteDesktopChangeActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindRemoteDesktopChangeActions;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    selection: () => window.remoteDesktopSelectionChanged(),
    kind: () => window.remoteDesktopKindChanged(),
    xfce: () => window.updateRemoteDesktopScript(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindSiteTunnelCredentialInputs() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindSiteTunnelCredentialInputs;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, () => window.onSiteTunnelCredentialInput());
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindSharedInputActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindInputActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'filter-local-pane': input => setPaneFilter('local', input.value),
    'filter-remote-pane': input => setPaneFilter('remote', input.value),
    'filter-bookmarks': () => window.filterBookmarksView(),
    'clear-picked-import-file': () => window.clearPickedImportFile(),
    'pref-install-script': () => window.onPrefInstallScriptInput(),
    'remote-desktop-script': () => window.onRemoteDesktopScriptInput(),
    'filter-sites': () => window.renderSites(),
    'filter-cached-host-keys': () => window.filterCachedHostKeys(),
    'mosh-script': () => onMoshScriptInput(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindSharedChangeActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindChangeActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'language-select': target => changeLanguage(target.value),
    'quick-protocol': () => window.quickProtocolChanged(),
    'bookmark-scope': target => window.openBookmarks(target.value),
    'session-url-format': () => window.updateSessionUrlDisplay(),
    'include-url-password': () => window.loadSessionUrl(),
    'import-source': () => window.scanImportSource(),
    'import-file': (_target, event) => window.handleImportFilePicked(event),
    'pref-resume-support': () => window.prefResumeSupportChanged(),
    'pref-install-script-target': () => window.loadPrefInstallScriptTarget(),
    'full-backup-file': () => window.fullBackupFileChanged(),
    'remote-transfer-target': () => window.remoteTransferTargetChanged(),
    'site-sort': () => window.renderSites(),
    'site-protocol': () => window.siteProtocolChanged(),
    'site-key-file': target => window.importSshKeyFile(target),
    'site-tunnel-toggle': () => window.siteTunnelChanged(),
    'site-tunnel-key-file': target => window.importSshKeyFile(target, 'siteTunnelKey'),
    'site-s3-protocol': () => window.siteS3ProtocolChanged(),
    'host-keys-file': (_target, event) => window.handleKnownHostsFilePicked(event),
    'sync-mode': () => window.syncModeChanged(),
    'sync-permissions': () => window.syncPermissionsChanged(),
    'sync-mirror': () => window.syncMirrorChanged(),
    'editor-encoding': () => window.changeEditorEncoding(),
    'search-target': () => window.onSearchTargetChange(),
    'search-contents': () => window.toggleSearchContents(),
    'transfer-resume-support': () => window.resumeSupportChanged(),
    'transfer-preset': () => window.selectTransferPreset(),
    'transfer-preset-permissions': () => window.transferPresetPermissionsChanged(),
    'kud-permissions': () => window.kudPermissionsChanged(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindCommonDialogActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'dialog-workspace-save': () => saveWorkspaceFromModal(),
    'dialog-workspace-open': () => openWorkspaces(),
    'dialog-bookmark-add-current': () => addBookmark(bookmarkSide),
    'dialog-bookmark-add-both': () => addBookmark('both'),
    'dialog-bookmark-open': () => openBookmarks(bookmarkSide),
    'dialog-session-url-load': () => loadPastedUrlIntoSiteManager(),
    'dialog-session-url-connect': () => connectPastedSessionUrl(),
    'dialog-session-url-copy': () => copySessionUrl(),
    'dialog-import-browse': () => $('importFileInput').click(),
    'dialog-import-scan': () => scanImportSource(),
    'dialog-import-run': () => runSessionImport(),
    'dialog-pref-tab-transfers': () => switchPrefTab('transfers'),
    'dialog-pref-tab-safety': () => switchPrefTab('safety'),
    'dialog-pref-tab-scripts': () => switchPrefTab('scripts'),
    'dialog-pref-open-host-keys': () => { closeModal('preferencesModal'); openHostKeysManager(); },
    'dialog-pref-open-backup': () => { closeModal('preferencesModal'); openFullBackup(); },
    'dialog-pref-open-cleanup': () => { closeModal('preferencesModal'); openCleanup(); },
    'dialog-pref-open-vault-recovery': () => { closeModal('preferencesModal'); openVaultStageRecovery(); },
    'dialog-pref-open-vault-password': () => { closeModal('preferencesModal'); openVaultPasswordChange(); },
    'dialog-pref-lock-vault': () => { closeModal('preferencesModal'); lockLocalVault(); },
    'dialog-pref-save-install-script': () => savePrefInstallScript(),
    'dialog-pref-reset-install-script': () => resetPrefInstallScript(),
    'dialog-pref-save': () => savePreferences(),
    'dialog-pref-reset': () => resetPreferences(),
    'dialog-cleanup-toggle-all': () => toggleCleanupAll(),
    'dialog-cleanup-run': () => runCleanup(),
    'dialog-vault-stage-inspect': () => inspectVaultStages(),
    'dialog-action-center-close': () => closeActionCenter(),
    'dialog-help-open-website': (_target, event) => { event.preventDefault(); openProjectWebsite(); },
    'dialog-help-terminal-copy': () => { closeModal('helpModal'); showTerminalCopyHelp(); },
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindConnectionSecurityDialogActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'connection-site-new': () => newSite(),
    'connection-site-copy': () => copySite(),
    'connection-site-rename': () => renameSite(),
    'connection-site-delete': () => deleteSite(),
    'connection-site-tab-general': () => switchSiteFormTab('general'),
    'connection-site-tab-network': () => switchSiteFormTab('network'),
    'connection-site-tab-protocol': () => switchSiteFormTab('protocol'),
    'connection-site-key-browse': () => $('siteKeyFileInput').click(),
    'connection-site-key-vault': () => openSshKeyVaultPicker('siteKey'),
    'connection-tunnel-key-browse': () => $('siteTunnelKeyFileInput').click(),
    'connection-tunnel-key-vault': () => openSshKeyVaultPicker('siteTunnelKey'),
    'connection-site-paste-url': () => promptPasteUrlIntoSiteManager(),
    'connection-site-save': () => saveSite(),
    'connection-site-connect': () => connectFromSiteManager(),
    'connection-site-alt-connect': () => connectFromSiteManager(true),
    'security-vault-close-host-keys': () => { closeModal('sshKeyVaultModal'); openHostKeysManager(); },
    'security-host-keys-import-default': () => importDefaultKnownHosts(),
    'security-host-keys-import-file': () => pickKnownHostsFile(),
    'security-host-keys-add': () => addCachedHostKey(),
    'security-host-keys-clear': () => clearCachedHostKeys(),
    'security-host-keys-refresh': () => refreshHostKeysManager(),
    'security-monitor-close': () => closeServerMonitor(),
    'security-vault-password-close': () => closeVaultPasswordChange(),
    'security-vault-password-change': () => changeVaultPassword(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindEditingAndSearchDialogActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'editor-sync-preview': () => previewSynchronization(),
    'editor-sync-run': () => runSynchronization(),
    'editor-close': () => closeEditor(),
    'editor-find': () => openEditorFind(),
    'editor-goto-line': () => openEditorGotoLine(),
    'editor-open-external': () => openInExternalEditor(),
    'editor-sync-external': () => syncExternalEditorNow(),
    'editor-close-external': () => closeExternalEditorSession(),
    'editor-reload': () => reloadEditorFile(),
    'editor-save-as': () => saveEditorFileAs(),
    'editor-save': () => saveEditorFile(),
    'editor-encoding-cancel': () => cancelEditorEncodingRetry(),
    'editor-encoding-retry': () => retryEditorEncoding(),
    'search-run': () => runSearch(),
    'search-copy-manifest': () => copySearchResultsManifest(),
    'custom-command-token-file': () => insertCustomCommandToken('{file}'),
    'custom-command-token-files': () => insertCustomCommandToken('{files}'),
    'custom-command-token-all-files': () => insertCustomCommandToken('!*'),
    'custom-command-token-current-directory': () => insertCustomCommandToken('!.'),
    'custom-command-token-current-path': () => insertCustomCommandToken('!/'),
    'custom-command-token-prompt': () => insertCustomCommandToken('!?Parameter?default!'),
    'custom-command-save': () => saveCustomCommand(),
    'custom-command-delete': () => deleteCustomCommand(),
    'custom-command-run': () => runCustomCommand(),
    'compare-directories-apply': () => applyCompareDirectoriesModal(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindTransferBackupAndProtocolDialogActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'workflow-refresh-s3-versions': () => refreshS3Versions(),
    'workflow-dav-lock': () => lockDavResource(),
    'workflow-dav-unlock': () => unlockDavResource(),
    'workflow-dav-load-lock-token': () => loadDavLockToken(),
    'workflow-dav-get-property': () => getDavProperty(),
    'workflow-dav-save-property': () => saveDavProperty(),
    'workflow-dav-remove-property': () => removeDavProperty(),
    'workflow-dav-get-etag': () => getDavEtag(),
    'workflow-dav-etag-match': () => setDavEtagPrecondition('match'),
    'workflow-dav-etag-no-match': () => setDavEtagPrecondition('nomatch'),
    'workflow-dav-etag-clear': () => clearDavEtagPrecondition(),
    'workflow-backup-close': () => closeFullBackup(),
    'workflow-backup-select-sessions': () => setBackupSessionSelection(true),
    'workflow-backup-deselect-sessions': () => setBackupSessionSelection(false),
    'workflow-backup-select-keys': () => setBackupKeySelection(true),
    'workflow-backup-deselect-keys': () => setBackupKeySelection(false),
    'workflow-backup-export': () => exportFullBackup(),
    'workflow-backup-review': () => reviewFullBackup(),
    'workflow-backup-import': () => importFullBackup(),
    'workflow-remote-transfer-run': () => runRemoteTransfer(),
    'workflow-remote-transfer-run-verified': () => runRemoteTransfer(true),
    'workflow-shell-upload-confirm': () => shellUploadConfirm(),
    'workflow-shell-upload-dismiss': () => shellUploadDismiss(),
    'workflow-host-key-cancel': () => cancelHostKey(),
    'workflow-host-key-accept': () => acceptHostKey(),
    'workflow-transfer-save-preset': () => saveCurrentTransferPreset(),
    'workflow-transfer-delete-preset': () => deleteSelectedTransferPreset(),
    'workflow-transfer-fill-rules': () => fillPresetRulesFromActiveTab(),
    'workflow-transfer-reset': () => resetTransferSettings(),
    'workflow-transfer-save': () => saveTransferSettings(),
    'workflow-xml-log-refresh': () => refreshXmlLogViewer(),
    'workflow-xml-log-clear': () => clearXmlLogFile(),
    'workflow-android-share-cancel': () => cancelAndroidShare(),
    'workflow-keep-up-to-date-start': () => startKeepUpToDate(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindRemoteDesktopAndTerminalActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'viewer-x2go-refresh-sessions': () => refreshX2GoSessions(),
    'viewer-x2go-terminate-session': () => terminateSelectedX2GoSession(),
    'viewer-rdp-load-script': () => loadRemoteDesktopScriptForEdit(),
    'viewer-rdp-save-script': () => saveCustomRemoteDesktopScript(),
    'viewer-rdp-reset-script': () => resetCustomRemoteDesktopScript(),
    'viewer-rdp-install': () => installRemoteDesktop(),
    'viewer-rdp-copy-script': () => copyRemoteDesktopScript(),
    'viewer-rdp-check': () => checkRemoteDesktop(),
    'viewer-rdp-launch': () => launchRemoteDesktop(),
    'viewer-rdp-close': () => closeBuiltinRdp(),
    'viewer-rdp-connect': () => connectBuiltinRdp(),
    'viewer-rdp-keyboard': () => showRdpKeyboard(),
    'viewer-rdp-toggle-scroll': () => toggleRdpScrollMode(),
    'viewer-rdp-toggle-right-click': () => toggleRdpRightClickMode(),
    'viewer-x2go-close': () => closeX2GoViewer(),
    'viewer-x2go-fit': () => fitX2GoViewer(),
    'viewer-x2go-send-clipboard': () => sendX2GoClipboard(),
    'viewer-x2go-suspend': () => suspendX2GoViewer(),
    'viewer-mosh-save-script': () => saveCustomMoshScript(),
    'viewer-mosh-reset-script': () => resetCustomMoshScript(),
    'viewer-mosh-install': () => installMoshOnServer(),
    'viewer-mosh-copy-script': () => copyMoshScript(),
    'viewer-mosh-fallback-ssh': () => fallbackMoshToSshTerminal(),
    'viewer-mosh-check': () => checkMoshServer(),
    'viewer-mosh-retry-open': () => retryOpenMoshTerminal(),
    'viewer-terminal-close': () => closeTerminal(),
    'viewer-terminal-copy-selection': () => copyTerminalSelection(),
    'viewer-terminal-clear-selection': () => clearTerminalSelection(),
    'viewer-terminal-decrease-size': () => changeTerminalTextSize(-1),
    'viewer-terminal-increase-size': () => changeTerminalTextSize(1),
    'viewer-terminal-copy-all': () => copyTerminalAllText(),
    'viewer-terminal-help': () => showTerminalCopyHelp(),
    'viewer-terminal-help-backdrop': (target, event) => {
      if (event.target === target) closeTerminalHelp();
    },
    'viewer-terminal-help-close': () => closeTerminalHelp(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindCommanderShellActions() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindClickActionEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    'shell-action-center': () => openActionCenter(),
    'shell-host-keys': () => openHostKeysManager(),
    'shell-preferences': () => openPreferences(),
    'shell-toggle-theme': () => toggleTheme(),
    'shell-new-session': () => openSiteManager(),
    'shell-new-tab': () => newTab(),
    'shell-new-local-tab': () => openNewLocalTabPrompt(),
    'shell-reconnect': () => reconnectTab(),
    'shell-workspaces': () => openWorkspaces(),
    'shell-session-url': () => openSessionUrl(),
    'shell-compare-options': () => openCompareDirectoriesModal(),
    'shell-synchronize': () => openSynchronize(),
    'shell-keep-up-to-date': () => openKeepUpToDate(),
    'shell-search': () => openSearch(),
    'shell-terminal': () => openTerminal(),
    'shell-remote-desktop': () => openRemoteDesktop(),
    'shell-server-monitor': () => openServerMonitor(),
    'shell-install-vault-key': () => openInstallVaultKey(),
    'shell-custom-commands': () => openCustomCommands(),
    'shell-toggle-sync-browse': () => toggleSyncBrowse(),
    'shell-toggle-hidden-files': () => toggleHiddenFiles(),
    'shell-toggle-explorer': () => toggleExplorerMode(),
    'shell-transfer-settings': () => openTransferSettings(),
    'shell-pin-host-key': () => pinHostKey(),
    'shell-dismiss-host-key': () => { (document.getElementById('hostKeyBar') as HTMLElement).style.display = 'none'; },
    'local-focus-pane': () => focusPane('local'),
    'local-parent-directory': () => goUp('local'),
    'local-home-directory': () => loadLocal(''),
    'local-refresh': () => loadLocal(state.local.path),
    'local-go-to-path': () => loadLocal((document.getElementById('localPathInput') as HTMLInputElement).value),
    'local-add-bookmark': () => addBookmark('local'),
    'local-bookmarks': () => openBookmarks('local'),
    'local-new-folder': () => newFolderPrompt('local'),
    'local-new-file': () => newFilePrompt('local'),
    'local-clear-filter': () => clearPaneFilter('local'),
    'local-select-by-mask': () => { focusPane('local'); selectByMaskPrompt(true); },
    'local-properties': () => { focusPane('local'); openProperties(); },
    'local-checksum': () => { focusPane('local'); openChecksum(); },
    'shell-copy-to-other-pane': () => copyToOtherPane(),
    'shell-move-to-other-pane': () => moveToOtherPane(),
    'shell-delete-selection': () => deletePrompt(state.focusPane),
    'shell-edit-selection': () => editSelected(),
    'shell-compare-directories': () => compareDirectories(),
    'shell-select-all': () => selectAllInFocusedPane(),
    'shell-clear-selection': () => clearFocusedSelection(),
    'remote-focus-pane': () => focusPane('remote'),
    'remote-parent-directory': () => goUp('remote'),
    'remote-root-directory': () => loadRemote('/'),
    'remote-refresh': () => loadRemote(state.remote.path),
    'remote-go-to-path': () => loadRemote((document.getElementById('remotePathInput') as HTMLInputElement).value),
    'remote-add-bookmark': () => addBookmark('remote'),
    'remote-bookmarks': () => openBookmarks('remote'),
    'remote-new-folder': () => newFolderPrompt('remote'),
    'remote-new-file': () => newFilePrompt('remote'),
    'remote-copy-to-server': () => openRemoteTransfer(),
    'remote-s3-versions': () => openS3Versions(),
    'remote-webdav-tools': () => openDavTools(),
    'remote-clear-filter': () => clearPaneFilter('remote'),
    'remote-quick-connect': () => quickConnectFromPane(),
    'remote-open-session-url': () => openPasteSessionUrl(),
    'remote-import-sessions': () => openImportSessions(),
    'remote-select-by-mask': () => { focusPane('remote'); selectByMaskPrompt(true); },
    'remote-properties': () => { focusPane('remote'); openProperties(); },
    'remote-checksum': () => { focusPane('remote'); openChecksum(); },
    'dock-queue-tab': () => dockTabClick('queue'),
    'dock-log-tab': () => dockTabClick('log'),
    'dock-cli-tab': () => dockTabClick('cli'),
    'queue-toggle-pause': () => togglePause(),
    'queue-retry-failed': () => retryAllFailedTasks(),
    'queue-clear-finished': () => clearFinished(),
    'queue-cancel-all': () => cancelAllTasks(),
    'log-open-xml': () => openXmlLogViewer(),
    'cli-clear-console': () => clearCliConsole(),
    'dock-expand-panel': () => toggleLowerPanelTall(),
    'dock-toggle-panel': () => toggleLowerPanel(),
    'queue-inspect-uploads': () => inspectRetainedUploads(),
    'cli-surface-click': (_target, event) => handleCliSurfaceClick(event),
    'cli-execute-command': () => { execCliCommand(); focusCliInput(); },
    'log-copy-context': () => copyLogContext(),
    'pane-context-open': () => paneContextOpen(),
    'pane-context-view': () => paneContextAction(() => viewSelected(paneContextState.side)),
    'pane-context-edit': () => paneContextAction(() => editSelected(paneContextState.side)),
    'pane-context-copy': () => paneContextTransfer(false),
    'pane-context-move': () => paneContextTransfer(true),
    'pane-context-new-file': () => paneContextAction(() => newFilePrompt(paneContextState.side)),
    'pane-context-new-folder': () => paneContextAction(() => newFolderPrompt(paneContextState.side)),
    'pane-context-rename': () => paneContextAction(() => renamePrompt(paneContextState.side)),
    'pane-context-duplicate': () => paneContextAction(() => promptDuplicate(paneContextState.side)),
    'pane-context-properties': () => paneContextAction(() => permissionsPrompt(paneContextState.side)),
    'pane-context-open-properties': () => paneContextAction(() => { focusPane(paneContextState.side); openProperties(); }),
    'pane-context-checksum': () => paneContextAction(() => { focusPane(paneContextState.side); openChecksum(); }),
    'pane-context-custom-commands': () => paneContextAction(() => { focusPane(paneContextState.side); openCustomCommands(); }),
    'pane-context-copy-path': () => paneContextCopyPath(),
    'pane-context-delete': () => paneContextAction(() => deletePrompt(paneContextState.side)),
    'shell-help': () => showHelp(),
    'shell-rename-selection': () => renamePrompt(state.focusPane),
    'shell-view-selection': () => viewSelected(),
    'shell-new-folder': () => newFolderPrompt(state.focusPane),
    'shell-change-permissions': () => permissionsPrompt(state.focusPane),
    'shell-disconnect-session': () => disconnectActiveTab(),
    'shell-retry-vault-lock': () => retryVaultConfigurationLock(),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function bindCliInputEvents() {
  const create = window.SSHBossCore && window.SSHBossCore.createCliInputController;
  const input = $('cliInput');
  if (typeof create !== 'function' || !input) return;
  const controller = create({
    input,
    output: $('cliOutput'),
    execute: () => { void execCliCommand(); },
  });
  cliInputController = controller;
  window.addEventListener('beforeunload', () => {
    controller.dispose();
    if (cliInputController === controller) cliInputController = null;
  }, {once: true});
}

function bindCommanderPaneEvents() {
  const bind = window.SSHBossCore && window.SSHBossCore.bindPaneDropEvents;
  if (typeof bind !== 'function') return;
  const unbind = bind(document, {
    dragOver: (side, event) => dragOverPane(side, event),
    dragLeave: (side, event) => dragLeavePane(side, event),
    drop: (side, event) => dropOnPane(side, event),
    contextMenu: (side, event) => openPaneContextMenu(side, event),
  });
  window.addEventListener('beforeunload', unbind, {once: true});
}

function focusPane(side: any) {
  state.focusPane = side;
  $('localPane').classList.toggle('active', side === 'local');
  $('remotePane').classList.toggle('active', side === 'remote');
  if (appShell) appShell.syncPane(side);
  if (state.explorer) applyExplorerMode();
}

function selectAllInFocusedPane() {
  const pane = state[state.focusPane];
  pane.selection.clear();
  visiblePaneEntries(state.focusPane).forEach((entry: any) => pane.selection.add(entry.name));
  if (appShell) appShell.setSelection(state.focusPane, pane.selection);
  renderPane(state.focusPane);
}

function clearFocusedSelection() {
  state[state.focusPane].selection.clear();
  if (appShell) appShell.setSelection(state.focusPane, []);
  renderPane(state.focusPane);
}

function invertFocusedSelection() {
  const pane = state[state.focusPane];
  const current = new Set(pane.selection);
  pane.selection.clear();
  visiblePaneEntries(state.focusPane).forEach((entry: any) => {
    if (!current.has(entry.name)) pane.selection.add(entry.name);
  });
  if (appShell) appShell.setSelection(state.focusPane, pane.selection);
  renderPane(state.focusPane);
}

async function selectByMaskPrompt(selectMode: any) {
  const defaultMask = state.lastSelectMask || '*';
  const question = selectMode ? t('Select files matching mask:') : t('Unselect files matching mask:');
  const raw = prompt(question, defaultMask);
  if (raw === null) return;
  const mask = raw.trim();
  if (!mask) return;
  state.lastSelectMask = mask;
  const pane = state[state.focusPane];
  const entries = pane.entries;
  const matches = await requestPaneFilterMatches(mask, entries);
  if (state[state.focusPane] !== pane || pane.entries !== entries || !matches) return;
  let changed = 0;
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index];
    if (!entry || !matches.has(index)) continue;
    if (selectMode) {
      if (!pane.selection.has(entry.name)) {
        pane.selection.add(entry.name);
        changed++;
      }
    } else if (pane.selection.has(entry.name)) {
      pane.selection.delete(entry.name);
      changed++;
    }
  }
  if (appShell) appShell.setSelection(state.focusPane, pane.selection);
  renderPane(state.focusPane);
  toast(selectMode
    ? tn('{count} item selected.', '{count} items selected.', changed, { count: changed })
    : tn('{count} item unselected.', '{count} items unselected.', changed, { count: changed }));
}

function openCompareDirectoriesModal() {
  if ($('compareCriteriaSelect')) {
    $('compareCriteriaSelect').value = state.compareCriteria || 'time_or_size';
  }
  if ($('compareIncludeDirs')) {
    $('compareIncludeDirs').checked = state.compareIncludeDirs !== false;
  }
  openModal('compareDirsModal');
}

async function applyCompareDirectoriesModal() {
  const mode = ($('compareCriteriaSelect') && $('compareCriteriaSelect').value) || 'time_or_size';
  const includeDirs = $('compareIncludeDirs') ? $('compareIncludeDirs').checked : true;
  state.compareCriteria = mode;
  state.compareIncludeDirs = includeDirs;
  try {
    localStorage.setItem('sshboss-compare-criteria', mode);
    localStorage.setItem('sshboss-compare-include-dirs', includeDirs ? '1' : '0');
  } catch (_: any) {}
  closeModal('compareDirsModal');
  await compareDirectories(mode, includeDirs);
}

async function compareDirectories(criteriaOverride?: any, includeDirsOverride?: any) {
  const tab = activeTab();
  if (!tab || (!tab.connected && !tab.is_local)) {
    toast(t('Not connected.'), true);
    return;
  }
  const mode = typeof criteriaOverride === 'string' && criteriaOverride
    ? criteriaOverride
    : (state.compareCriteria || 'time_or_size');
  const includeDirs = typeof includeDirsOverride === 'boolean'
    ? includeDirsOverride
    : (state.compareIncludeDirs !== false);
  const compared = await apiPost('/api/compare-directories', {
    criteria: mode,
    include_dirs: includeDirs,
    local_entries: state.local.entries || [],
    remote_entries: state.remote.entries || [],
  });
  if (!compared || !compared.success) {
    toast(errorMessage(compared && compared.error, t('Not connected.')), true);
    return;
  }
  state.local.selection.clear();
  state.remote.selection.clear();
  for (const name of compared.local_selected || []) state.local.selection.add(name);
  for (const name of compared.remote_selected || []) state.remote.selection.add(name);
  if (appShell) appShell.setSelection(state.focusPane, state[state.focusPane].selection);
  renderPane('local');
  renderPane('remote');
  const localCount = state.local.selection.size;
  const remoteCount = state.remote.selection.size;
  if (localCount === 0 && remoteCount === 0) {
    toast(t('Directories match — no differences found.'));
  } else {
    toast(t('Directory comparison selected {local} local and {remote} remote item(s).', {
      local: localCount,
      remote: remoteCount,
    }));
  }
}

/* ------------------------------------------------------------------ *
 * File operations                                                    *
 * ------------------------------------------------------------------ */

function actionUpload() { transfer('upload'); }
function actionDownload() { transfer('download'); }

let sharingFiles = false;
let androidSharePollTimer: any = null;

async function pollAndroidShareStatus() {
  const status = await apiGet('/api/android/share/status');
  if (!status || !status.success || !$('androidShareProgressText')) return;
  if (status.cancelled) {
    $('androidShareProgressText').textContent = t('Cancelling file staging…');
    return;
  }
  if (status.files_total > 0) {
    $('androidShareProgressText').textContent = t('Staging file {done} of {total} ({size})…', {
      done: Math.min(status.files_done + 1, status.files_total),
      total: status.files_total,
      size: formatBytes(status.bytes_done || 0),
    });
  }
}

async function cancelAndroidShare() {
  if ($('androidShareCancelBtn')) $('androidShareCancelBtn').disabled = true;
  if ($('androidShareProgressText')) $('androidShareProgressText').textContent = t('Cancelling file staging…');
  await apiPost('/api/android/share/cancel', {});
}

async function shareSelectedFiles() {
  const caps = hostCaps();
  const core = window.SSHBossCore;
  if (!core || !caps || !core.isAndroidHost(caps) || !caps.nativeIpc || !caps.shareIntents ||
      !core.shareFiles || !core.nativeInvoker(window)) return;
  if (sharingFiles) return;
  const pane = state.focusPane;
  const names = selectedNames(pane);
  if (!names.length) { toast(t("Select files in the {side} panel first.", {side: sideLabel(pane)}), true); return; }
  const tab = activeTab();
  if (pane === 'remote' && (!tab || !tab.connected)) { toast(t("Not connected."), true); return; }
  if (names.length > 32 || names.some((name: any) => {
    const entry = state[pane].entries.find((item: any) => item.name === name);
    return !entry || entry.is_dir || isSymlinkEntry(entry);
  })) {
    toast(t("Select up to 32 regular files to share."), true); return;
  }
  if (!confirm(t("Share the selected files with another app? Remote files will be downloaded to private temporary storage; you can cancel while staging. The receiving app may keep a copy. Temporary copies are removed after 24 hours on a later app launch or share, when possible."))) return;
  const source = {
    side: pane === 'remote' && !(tab && tab.is_local) ? 'remote' : 'local',
    tab: tab ? tab.id : null,
    directory: state[pane].path,
    names: names.slice(),
  };
  sharingFiles = true;
  $('androidShareMenuItem').disabled = true;
  toast(t("Preparing files for sharing…"));
  if (source.side === 'remote') {
    if ($('androidShareCancelBtn')) $('androidShareCancelBtn').disabled = false;
    if ($('androidShareProgressText')) $('androidShareProgressText').textContent = t("Preparing files for sharing…");
    openModal('androidShareModal');
    androidSharePollTimer = setInterval(() => { void pollAndroidShareStatus(); }, 400);
  }
  let opened = false;
  try {
    await window.SSHBossCore.shareFiles(source as any);
    opened = true;
  } catch (error: any) {
    toast(errorMessage(String(error), t("Could not share the selected files.")), true);
  } finally {
    if (androidSharePollTimer) { clearInterval(androidSharePollTimer); androidSharePollTimer = null; }
    if (source.side === 'remote') closeModal('androidShareModal');
    sharingFiles = false;
    $('androidShareMenuItem').disabled = false;
  }
  // The host answers when the chooser opened, not when anything arrived: the
  // receiver reads its copies at its own pace and may keep them, so a share is
  // a grant. Say that, rather than reporting a delivery that did not happen.
  if (opened) toast(t("The Android chooser is open. The app you pick reads the copies it was granted, and may keep them."));
}

function copyToOtherPane() {
  if (state.focusPane === 'local') actionUpload();
  else actionDownload();
}

async function moveToOtherPane() {
  const source = state.focusPane;
  const names = selectedNames(source);
  if (!names.length) {
    toast(t("Select files in the {side} panel first.", {side: sideLabel(source)}), true);
    return;
  }
  const tab = activeTab();
  if (!tab || !tab.connected) { toast(t("Not connected."), true); return; }
  if (isSafPath(state.local.path) || (tab.is_local && isSafPath(state.remote.path))) {
    toast(t("Moving into or out of an Android granted folder is unsupported; copy the item and delete the source manually after verifying it."), true);
    return;
  }
  const directories = names.filter(name => {
    const entry = state[source].entries.find((item: any) => item.name === name);
    return entry && entry.is_dir;
  });
  // A local-to-local move rewrites a tree on this machine, so a folder is
  // one entry the queue can copy recursively. A remote move still uses a
  // single upload/download command per file.
  if (directories.length && !tab.is_local) {
    toast(t("Cross-panel move currently supports files only. Copy folders, then remove them separately."), true);
    return;
  }
  const direction = source === 'local' ? 'upload' : 'download';
  const destination = source === 'local' ? state.remote.path : state.local.path;
  const question = tab.is_local ?
    t("Move {count} item(s) to {destination}?\n\nLocal moves require a new destination on the same filesystem.", {count: names.length, destination}) :
    t("Move {count} file(s) to {destination}?\n\nThe source is removed only after its transfer completes successfully.", {count: names.length, destination});
  if (!confirm(question)) return;
  // A move deletes its source when the transfer lands, so it never takes
  // the mask or the speed limit from the dialog by accident: those decide
  // which files go, and a move was asked for these specific ones.
  const result = await queueWithOverwriteDecision('/api/transfer/move', Object.assign({
    tab: tab.id,
    direction: direction,
    names: names,
    local_dir: state.local.path,
    remote_dir: state.remote.path,
    resume: false, // Safe resumption is not implemented for moves.
    preserve_time: transferSettings.preserveTime !== false
  }, transferSettings.priority ? { priority: true } : {}), names);
  if (result.pending_conflict_operation) {
    toast(t("Waiting for overwrite decision in the queue."));
    switchTab('queue');
    refreshQueue();
  } else if (result.success) {
    toast(tab.is_local ?
      t("{count} local move(s) queued.", {count: names.length}) :
      t("{count} move(s) queued. Source files are removed after successful transfer.", {count: names.length}));
    switchTab('queue');
    refreshQueue();
  } else {
    toast(errorMessage(result.error, t("Cannot queue the move.")), true);
  }
}

/* Page adapter for the typed shared queue/conflict workflow. */
async function queueWithOverwriteDecision(endpoint: any, payload: any, _names?: any) {
  const queue = window.SSHBossCore && window.SSHBossCore.queueWithOverwriteDecision;
  if (typeof queue !== 'function') throw new Error('Shared queue approval logic is unavailable.');
  return queue(apiPost, endpoint, payload, {
    autoOverwrite: !payload.accept_ftp_rename_risk && !!preferences && preferences.confirm_overwrite === false,
    confirm: (message: any) => confirm(message),
    t,
  });
}

async function transfer(direction: any, namesOverride?: any) {
  const source = direction === 'upload' ? 'local' : 'remote';
  const names = namesOverride && namesOverride.length ?
    namesOverride : selectedNames(source);
  if (!names.length) {
    toast(t("Select something in the {side} pane first.", {side: sideLabel(source)}), true);
    return;
  }
  const tab = activeTab();
  if (!tab || !tab.connected) { toast(t("Not connected."), true); return; }
  // A granted local side stages through temporary files on the way in or
  // out, so transfers are offered for granted folders on both tab kinds.
  const endpoint = direction === 'upload' ? '/api/transfer/upload' : '/api/transfer/download';
  const payload = Object.assign({
    tab: tab.id,
    names: names,
    local_dir: state.local.path,
    remote_dir: state.remote.path
  }, transferOptions());
  const result = await queueWithOverwriteDecision(endpoint, payload, names);
  if (result.pending_conflict_operation) {
    toast(t("Waiting for overwrite decision in the queue."));
    switchTab('queue');
    refreshQueue();
  } else if (result.success) {
    toast(tn("{count} transfer queued.", "{count} transfers queued.", names.length));
    switchTab('queue');
    refreshQueue();
  } else {
    toast(errorMessage(result.error, t("Cannot queue the transfer.")), true);
  }
}

async function newFilePrompt(side: any) {
  const target = side || state.focusPane;
  if (target === 'remote') {
    const tab = activeTab();
    if (!tab || (!tab.connected && !tab.is_local)) {
      toast(t('Not connected.'), true);
      return;
    }
  }
  const baseDir = target === 'remote' ? state.remote.path : state.local.path;
  if (!baseDir) {
    toast(t('Open a directory in the {side} panel first.', {side: sideLabel(target)}), true);
    return;
  }
  const rawName = prompt(t("Name of the new file in {path}", {path: baseDir}));
  if (!rawName) return;
  const leaf = rawName.trim();
  if (!leaf || leaf === '.' || leaf === '..' || leaf.includes('/') || leaf.includes('\\')) {
    toast(t('Enter a single valid file name without path separators.'), true);
    return;
  }
  await openNewFileInEditor(joinPath(baseDir, leaf), target);
}

async function newFolderPrompt(side: any) {
  const target = side || state.focusPane;
  const name = prompt(t("Name of the new folder in {path}", {path: target === 'remote' ? state.remote.path : state.local.path}));
  if (!name) return;
  const endpoint = target === 'remote' ? '/api/remote/mkdir' : '/api/local/mkdir';
  const result = await apiPost(endpoint, { tab: tabId(), name: name });
  if (!result.success) toast(errorMessage(result.error, t("Cannot create the folder.")), true);
  await refreshPanes(target);
}

async function renamePrompt(side: any) {
  const target = side || state.focusPane;
  const names = selectedNames(target);
  if (names.length !== 1) { toast(t("Select exactly one item to rename."), true); return; }
  const newName = prompt(t("New name:"), names[0]);
  if (!newName || newName === names[0]) return;
  const endpoint = target === 'remote' ? '/api/remote/rename' : '/api/local/rename';
  // A rename never replaces an existing entry. `conflict` is the answer for a
  // name already taken, and it is the user's decision - the same overwrite
  // rule every other entry in this page follows - never a silent one.
  let result = await apiPost(endpoint, { tab: tabId(), old_name: names[0], new_name: newName });
  if (result.conflict && confirm(t("An item named {name} already exists here. Replace it?", {name: newName}))) {
    result = await apiPost(endpoint, { tab: tabId(), old_name: names[0], new_name: newName, overwrite: true });
  }
  if (result.directory_move_risk && confirm(t("The server's directory ETag may not cover all children. Files added or changed concurrently may be moved too. Continue?"))) {
    result = await apiPost(endpoint, { tab: tabId(), old_name: names[0], new_name: newName, accept_directory_move_risk: true });
  }
  if (!result.success) toast(errorMessage(result.error, t("Cannot rename.")), true);
  await refreshPanes(target);
}

async function permissionsPrompt(side: any) {
  const target = side || state.focusPane;
  const names = selectedNames(target);
  if (!names.length) { toast(t("Select an item in the {side} panel first.", {side: sideLabel(target)}), true); return; }
  // The remote pane of a local tab is the other local directory, so it is
  // checked too; a server path can never be a granted folder.
  const chmodTab = activeTab();
  const chmodPath = target === 'local' ? state.local.path :
    (chmodTab && chmodTab.is_local ? state.remote.path : null);
  const chmodGap = chmodPath === null ? null : safGap('permissions', chmodPath);
  if (chmodGap) { toast(chmodGap, true); return; }
  const value = prompt(t("Permissions (octal), e.g. 644:"), '644');
  if (!value) return;
  const endpoint = target === 'remote' ? '/api/remote/chmod' : '/api/local/chmod';
  for (const name of names) {
    const result = await apiPost(endpoint, { tab: tabId(), name: name, permissions: value });
    if (!result.success) toast(errorMessage(result.error, t("Cannot change the permissions.")), true);
  }
  await refreshPanes(target);
}

async function deletePrompt(side: any) {
  const target = side || state.focusPane;
  const names = selectedNames(target);
  if (!names.length) { toast(t("Select something to delete first."), true); return; }
  const ask = !(preferences && preferences.confirm_delete === false);
  if (ask && !confirm(t("Delete {count} item(s) from the {side} side?\n\n{names}", {count: names.length, side: sideLabel(target), names: names.join('\n')}))) {
    return;
  }
  const endpoint = target === 'remote' ? '/api/remote/delete' : '/api/local/delete';
  const items: any[] = target === 'remote'
    ? names.map((name: any) => {
        const entry = state.remote.entries.find((item: any) => item.name === name);
        return { name: name, is_dir: Boolean(entry && entry.is_dir && !isSymlinkEntry(entry)) };
      })
    : names;
  const payload: Record<string, any> = { tab: tabId(), names: items };
  // A directory is an unknown number of entries, so the walk belongs on the
  // queue where a dropped connection leaves a row that can be retried; a
  // plain file list still deletes inline and answers in one reply.
  const hasDirectory = target === 'remote' && items.some((item: any) => item && item.is_dir);
  if (hasDirectory) payload.recursive = true;
  const result = await apiPost(endpoint, payload);
  if (result.success && Array.isArray(result.queued) && result.queued.length) {
    // The row is the answer, so the queue is shown growing instead of a toast
    // claiming the entries are gone. One later refresh shows what the pass
    // removed; a failure leaves a row that says where it stopped.
    refreshQueue();
    setTimeout(() => { refreshPanes(target); }, 1500);
    return;
  }
  if (!result.success) {
    toast(errorMessage(result.error, t("Cannot delete.")), true);
  } else if (Array.isArray(result.failed) && result.failed.length) {
    // A mixed response may have deleted some names but left another tree
    // partially intact. Do not silently treat the whole request as success.
    const details = result.failed.map((item: any) => String(item.name || '') + ': ' +
      errorMessage(item.error, t("Cannot delete."))).join('\n');
    toast(details, true);
  }
  await refreshPanes(target);
}

async function refreshPanes(side?: any) {
  if (!side || side === 'local') await loadLocal(state.local.path);
  if (!side || side === 'remote') await loadRemote(state.remote.path);
}

async function refreshAll() {
  await refreshStatus();
  await refreshPanes(null);
  refreshQueue();
}

/* ------------------------------------------------------------------ *
 * Site manager & vault key server installation                       *
 * ------------------------------------------------------------------ */

const {
  loadSessions, openSiteManager, fillSiteForm, newSite, defaultPort,
  siteProtocolChanged, connectFromSiteManager, refreshSshKeyVaultPicker,
  refreshImportedSite, switchSiteFormTab, saveSite, copySite, deleteSite,
  renameSite, openInstallVaultKey, openSshKeyVaultPicker,
} = Object.assign(window, window.SSHBossCore.createSiteManagerController({
  $, t, state, activeTab, canInstallVaultKey, openModal,
  closeModal, toast, errorMessage, addClientLog, switchTab,
  renderRemoteEmptyHub, refreshStatus, refreshLogs, loadLocal,
  loadRemote,
  loadTransferPresets: () => window.loadTransferPresets(),
  openRemoteDesktop: (id: any) => window.openRemoteDesktop(id),
  showHostKeyChallenge, apiGet, apiPost,
}));

/* ------------------------------------------------------------------ *
 * Named workspaces, bookmarks, session URL, host keys, and importers *
 * ------------------------------------------------------------------ */

const {
  openWorkspaces, saveWorkspacePrompt, saveWorkspaceFromModal,
  openBookmarks, addBookmark, bookmarkSide,
  openHostKeysManager, refreshHostKeysManager, addCachedHostKey,
  clearCachedHostKeys, pickKnownHostsFile, importDefaultKnownHosts,
  openPasteSessionUrl, loadPastedUrlIntoSiteManager, connectPastedSessionUrl,
  promptPasteUrlIntoSiteManager, openSessionUrl, copySessionUrl,
} = Object.assign(window, window.SSHBossCore.createWorkspacesBookmarksController({
  $, t, tn, sideLabel, state, openModal, closeModal, toast, errorMessage,
  refreshStatus, refreshPanes, refreshQueue, loadLocal, loadRemote,
  automaticChallenges, showNextAutomaticChallenge, apiGet, apiPost,
}));

const {
  openImportSessions, scanImportSource, runSessionImport,
  checkNativeLaunchUrl,
} = Object.assign(window, window.SSHBossCore.createSessionInterchangeController({
  $, t, tn, state, activeTab, hostCaps,
  nativeInvokeLaunchUrl: () => {
    const core = window.SSHBossCore;
    const invoke = core && core.nativeInvoker(window);
    return invoke ? invoke.invoke('sshboss_take_launch_url') : Promise.resolve(null);
  },
  openModal, closeModal, toast, errorMessage,
  openSiteManager: async () => { await openSiteManager(); }, fillSiteForm, connectFromSiteManager: async (auto: any) => { await connectFromSiteManager(auto); }, loadSessions: async () => { await loadSessions(); },
  apiGet, apiPost,
}));

/* ------------------------------------------------------------------ *
 * Synchronization and remote editor                                  *
 * ------------------------------------------------------------------ */

const {
  openSynchronize, previewSynchronization, runSynchronization,
} = Object.assign(window, window.SSHBossCore.createSynchronizationController({
  $, t, translateReason, state: state as any, tabId,
  openModal, closeModal, switchTab, refreshQueue: async () => { await refreshQueue(); },
  toast, errorMessage, apiPost,
}));

const editorModalController = window.SSHBossCore.createEditorModalController({
  $, t, languageTag, state: state as any, activeTab, tabId, selectedNames, sideLabel,
  loadLocal, loadRemote, refreshPanes, openModal, closeModal,
  toast, errorMessage, apiGet, apiPost,
});
const {
  openEditor, openNewFileInEditor, saveEditorFile, saveEditorFileAs,
  reloadEditorFile, closeEditor, openEditorFind, openEditorGotoLine,
  retryEditorEncoding, cancelEditorEncodingRetry,
  populateEncodingSelects, selectEncoding,
  openInExternalEditor, syncExternalEditorNow, closeExternalEditorSession,
  updateExternalEditorControls,
} = Object.assign(window, editorModalController);
window.addEventListener('beforeunload', editorModalController.disposeEditorFormatChangeListener, {once: true});

/* ------------------------------------------------------------------ *
 * Search and keep-up-to-date                                         *
 * ------------------------------------------------------------------ */

const {
  openSearch, runSearch, copySearchResultsManifest,
  openKeepUpToDate, startKeepUpToDate,
} = Object.assign(window, window.SSHBossCore.createSearchAndKudController({
  $, t, tn, state: state as any, activeTab, tabId, populateEncodingSelects, selectEncoding,
  formatBytes,
  loadLocal, loadRemote, renderPane, openEditor,
  transferOptions: () => window.transferOptions(),
  queueWithOverwriteDecision, refreshQueue, switchTab,
  openModal, closeModal, toast, errorMessage, apiPost,
}));

/* ------------------------------------------------------------------ *
 * Queue, log and CLI                                                 *
 * ------------------------------------------------------------------ */

/* The Android foreground service, for the hosts that have one.
 *
 * Without it a transfer stops whenever the app leaves the foreground: the
 * process is frozen and the upload dies with it, which is the one behaviour
 * the desktop window never had. The queue is the only place
 * that knows a transfer is running, so it starts and stops the service from
 * there, and it reports byte progress at the same time. A host without the
 * bridge (the desktop window) gets an inert object and pays one boolean
 * check per poll. */
let foregroundBridge: any = null;
let foregroundBridgeCtor: any = null;
let foregroundController: any = null;

function foregroundService() {
  const ctor = window.SSHBossCore && typeof window.SSHBossCore.ForegroundTransferBridge === 'function'
    ? window.SSHBossCore.ForegroundTransferBridge
    : null;
  if (!ctor) return null;
  const caps = hostCaps();
  if (caps && !caps.foregroundTransfers) return null;
  if (foregroundBridge && foregroundBridgeCtor === ctor) return foregroundBridge;
  try {
    foregroundBridge = new ctor(
      window.SSHBossCore.nativeInvoker ? window.SSHBossCore.nativeInvoker() : null,
    );
    foregroundBridgeCtor = ctor;
  } catch (error: any) {
    foregroundBridge = null;
    foregroundBridgeCtor = null;
  }
  return foregroundBridge;
}

function syncForegroundService() {
  const Controller = window.SSHBossCore && window.SSHBossCore.ForegroundTransferController;
  if (typeof Controller !== 'function') return;
  if (!foregroundController) {
    foregroundController = new Controller({
      getBridge: foregroundService,
      transferTitle: count => t("Transfer Queue ({count})", {count}),
      terminalTitle: kind => kind === 'mosh' ? t('Mosh Terminal') : t('Terminal'),
      tunnelKeepaliveRunning: () => typeof isAndroidDesktopTunnelKeepaliveRunning === 'function' &&
        isAndroidDesktopTunnelKeepaliveRunning(),
    });
  }
  const terminal = embeddedTerminal && embeddedTerminal.view
    ? (embeddedTerminal.isMosh ? 'mosh' : 'terminal')
    : null;
  foregroundController.sync(state.queue, terminal);
}

async function inspectRetainedUploads() {
  const container = $('uploadRecoveryList');
  const tab = activeTab();
  container.textContent = '';
  if (!tab || !tab.connected || tab.is_local) {
    container.textContent = t('Upload recovery requires a connected S3 session.');
    return;
  }
  const result = await apiPost('/api/uploads/recovery/list', { tab: tab.id });
  if (result.error) { container.textContent = String(result.error); return; }
  const records = Array.isArray(result.records) ? result.records.slice(0, 64) : [];
  if (!records.length) { container.textContent = t('No retained uploads for this session.'); return; }
  for (const record of records) {
    if (!record || typeof record.identity !== 'string' || !/^[0-9a-f]{64}$/.test(record.identity)) continue;
    const row = document.createElement('div');
    const label = document.createElement('span');
    const descriptions: Record<string, string> = {
      prepared: t('Upload capture retained; publication has not started.'),
      unknown: t('Upload outcome unknown. Inspect the destination before retrying.'),
      published: t('Upload publication confirmed; capture retained.'),
      destination_verified: t('Matching destination bytes observed; publication ownership is not established.')
    };
    label.textContent = String(record.destination || '') + ' — ' +
      (Object.prototype.hasOwnProperty.call(descriptions, record.state) ? (descriptions as Record<string, string>)[record.state] : t('Upload recovery record unavailable.'));
    row.appendChild(label);
    for (const action of ['reconcile', 'retire']) {
      const allowed = action === 'reconcile'
        ? record.state === 'unknown' && record.can_reconcile === true
        : ['published', 'destination_verified'].includes(record.state) && record.can_retire === true;
      if (!allowed) continue;
      const button = document.createElement('button');
      button.className = 'btn tiny';
      button.textContent = action === 'reconcile' ? t('Reconcile retained upload') : t('Retire retained capture');
      button.addEventListener('click', async () => {
        const message = action === 'reconcile'
          ? t('Read and compare the destination without retrying publication?')
          : t('Remove the retained capture? Remote objects and original sources will not be deleted.');
        if (!confirm(message)) return;
        button.disabled = true;
        try {
          const body = { tab: tab.id, identity: record.identity, confirm: true };
          const reply = action === 'reconcile'
            ? await apiPost('/api/uploads/recovery/reconcile', body)
            : await apiPost('/api/uploads/recovery/retire', body);
          if (reply.error) { toast(String(reply.error)); return; }
          await inspectRetainedUploads();
        } finally { button.disabled = false; }
      });
      row.appendChild(button);
    }
    container.appendChild(row);
  }
}

/* The tab caption is the only queue affordance visible when another dock
 * tab is selected, so a pending overwrite decision is counted there and not
 * only inside the queue panel. */
function updateQueueTabLabel() {
  const pending = Array.isArray(state.pendingConflicts) ? state.pendingConflicts.length : 0;
  $('tabQueueBtn').textContent = pending
    ? t("Transfer Queue ({count} · {pending} to decide)", {count: state.queue.length, pending})
    : t("Transfer Queue ({count})", {count: state.queue.length});
}

let queueRequestSequence = 0;
let queueAppliedSequence = 0;
let previousQueueStatuses: any = null;

function sameTransferDirectory(left: any, right: any, local: any) {
  if (typeof left !== 'string' || typeof right !== 'string' || !left || !right) return false;
  const normalize = (value: any) => {
    if (isSafPath(value)) return value.replace(/\/+$/, '');
    if (local && /^[A-Za-z]:[\\/]/.test(value)) return value.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    return value.replace(/\/+$/, '') || '/';
  };
  return normalize(left) === normalize(right);
}

async function refreshTransferDestination(side: any, tab: any, destination: any) {
  const localPaths = side === 'local' || !!tab.is_local;
  const parent = localPaths ? localParentPath(destination) : parentPath(destination);
  // Let any navigation already in progress finish before deciding whether
  // this is still the directory on screen; never navigate back to an old one.
  const pending = side === 'local' ? localListingQueue : remoteListingQueue;
  await pending;
  const currentTab = activeTab();
  if (tabId() !== tab.id || (side === 'remote' && !(currentTab && currentTab.connected)) ||
      !sameTransferDirectory(state[side].path, parent, localPaths)) return;
  if (side === 'local') await loadLocal(state.local.path, { preserveSelection: true });
  else await loadRemote(state.remote.path, { preserveSelection: true });
}

function refreshCompletedTransfers(tasks: any) {
  const previous = previousQueueStatuses;
  previousQueueStatuses = new Map(tasks.map((task: any) => [task.id, task.status]));
  if (!previous) return; // Existing completed history is not a new transfer.
  const tab = activeTab();
  if (!tab) return;
  const refreshes = new Map<string, any>();
  for (const task of tasks) {
    if (task.status !== 'Completed' || previous.get(task.id) === 'Completed' ||
        typeof task.destination !== 'string' || !task.destination) continue;
    const direction = String(task.direction || task.type || '').toLowerCase();
    let side;
    if (direction === 'download') side = 'local';
    else if (direction === 'upload' || direction === 'copy' || direction === 'move') side = 'remote';
    else continue;
    // A remote path belongs to one session; local downloads may be shown in
    // another tab if its local pane is displaying that same directory.
    if (side === 'remote' && task.tab_id !== tab.id) continue;
    const localPaths = side === 'local' || !!tab.is_local;
    const parent = localPaths ? localParentPath(task.destination) : parentPath(task.destination);
    const key = side + ':' + parent;
    if (!refreshes.has(key)) refreshes.set(key, { side, destination: task.destination });
  }
  for (const item of refreshes.values()) {
    void refreshTransferDestination(item.side, tab, item.destination).catch(error => {
      console.warn('Unable to refresh the transfer destination:', error);
    });
  }
}

async function refreshQueue() {
  const sequence = ++queueRequestSequence;
  const data = await apiGet('/api/transfers');
  if (!data || data.success === false || !Array.isArray(data.transfers) || sequence < queueAppliedSequence) return;
  queueAppliedSequence = sequence;
  state.queue = Array.isArray(data.transfers)
    ? data.transfers.filter((task: any) => task && typeof task === 'object' && Number.isSafeInteger(task.id) && task.id >= 0)
    : [];
  refreshCompletedTransfers(state.queue);
  state.paused = !!data.paused;
  state.pendingConflicts = Array.isArray(data.pending_conflicts) ? data.pending_conflicts : [];
  renderPendingConflicts();
  syncForegroundService();
  $('pauseBtn').textContent = state.paused ? t("Resume") : t("Pause");
  updateQueueTabLabel();
  const tbody = $('queueList');
  tbody.innerHTML = '';
  if (!state.queue.length) {
    tbody.innerHTML = ("<tr><td colspan=\"5\" class=\"queue-empty\">" + escapeHtml(t("No transfers in the queue.")) + "</td></tr>");
    return;
  }
  const queuedIds = state.queue
    .filter((item: any) => String(item.status === undefined || item.status === null ? '' : item.status) === 'Queued')
    .map((item: any) => item.id);
  for (const task of state.queue) {
    const row = document.createElement('tr');
    // A task with no status would throw out of the queue refresh, which
    // stopped every later transfer from being listed at all.
    const status = String(task.status === undefined || task.status === null ? '' : task.status);
    const rawPercent = Number(task.percent);
    const percent = Number.isFinite(rawPercent) ? Math.max(0, Math.min(100, rawPercent)) : 0;
    const speedText = status === 'Running' && task.speed_bps > 0
      ? ' · ' + formatBytes(task.speed_bps) + '/s'
      : '';
    const bar = task.bytes_total
      ? '<div class="progress"><div class="progress-bar" style="width:' + percent + '%"></div></div>' +
        '<span class="progress-text">' + formatBytes(task.bytes_done) + ' / ' +
        formatBytes(task.bytes_total) + escapeHtml(speedText) + '</span>'
      : '<span class="progress-text">' + escapeHtml(task.detail || '') + '</span>';
    const actions: HTMLElement[] = [];
    const addQueueAction = (label: any, title: any, disabled: any, action: any) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn tiny';
      button.textContent = t(label);
      if (title) button.title = t(title);
      button.disabled = disabled;
      button.addEventListener('click', action);
      actions.push(button);
    };
    if (status === 'Queued') {
      const qIdx = queuedIds.indexOf(task.id);
      const isFirstQueued = qIdx <= 0;
      const isLastQueued = qIdx === -1 || qIdx >= queuedIds.length - 1;
      addQueueAction('Top', 'Move to front of queue', isFirstQueued, () => { void prioritizeTask(task.id, 'top'); });
      addQueueAction('Up', 'Move up in queue', isFirstQueued, () => { void prioritizeTask(task.id, 'up'); });
      addQueueAction('Down', 'Move down in queue', isLastQueued, () => { void prioritizeTask(task.id, 'down'); });
      addQueueAction('Bottom', 'Move to end of queue', isLastQueued, () => { void prioritizeTask(task.id, 'bottom'); });
    }
    if (status === 'Running' || status === 'Queued') {
      addQueueAction('Cancel', '', false, () => { void cancelTask(task.id); });
    }
    if ((status === 'Failed' || status === 'Cancelled') && task.retryable !== false) {
      addQueueAction('Retry', '', false, () => { void retryTask(task.id); });
    }
    // Explain explicit server refusals without treating API codes as prose
    // or changing compatibility with older snapshots lacking retryable.
    let retryBlocked = '';
    if ((status === 'Failed' || status === 'Cancelled') && task.retryable === false) {
      switch (task.retry_blocked_reason) {
        case 'captured_upload_requires_review':
          retryBlocked = t('Captured upload cannot be retried automatically. Inspect its publication state.');
          break;
        case 'cleanup_started':
          retryBlocked = t('Retry unavailable: staging cleanup has started. Start a new transfer.');
          break;
        case 'staging_unavailable':
          retryBlocked = t('Retry unavailable: staged upload data is unavailable. Start a new transfer.');
          break;
        default:
          retryBlocked = t('Retry is unavailable for this task.');
      }
    }
    let publicationDetail = '';
    switch (task.upload_publication_state) {
      case 'prepared': publicationDetail = t('Upload capture retained; publication has not started.'); break;
      case 'publishing':
      case 'busy': publicationDetail = t('Upload publication is active; its outcome is not yet confirmed.'); break;
      case 'published': publicationDetail = t('Upload publication confirmed; capture retained.'); break;
      case 'unknown': publicationDetail = t('Upload outcome unknown. Inspect the destination before retrying.'); break;
      case 'destination_verified': publicationDetail = t('Matching destination bytes observed; publication ownership is not established.'); break;
    }
    row.innerHTML =
      '<td>' + escapeHtml(t(task.type)) + '</td>' +
      '<td title="' + escapeHtml(task.source) + '">' + escapeHtml(task.source) + '</td>' +
      '<td title="' + escapeHtml(task.destination) + '">' + escapeHtml(task.destination) + '</td>' +
      '<td>' + bar + '</td>' +
      '<td><span class="status status-' + status.toLowerCase().replace(/[^a-z]/g, '') + '">' +
      escapeHtml(t(status)) + '</span><br><span class="queue-actions"></span>' +
      (publicationDetail ? '<div class="queue-publication-state">' + escapeHtml(publicationDetail) + '</div>' : '') +
      (retryBlocked ? '<div class="queue-retry-blocked">' + escapeHtml(retryBlocked) + '</div>' : '') +
      (task.error ? '<div class="queue-operation-error">' + escapeHtml(task.error) + '</div>' : '') +
      (task.cleanup_error ? '<div class="queue-cleanup-error" role="alert">' + escapeHtml(task.cleanup_error) + '</div>' : '') + '</td>';
    const actionContainer = row.querySelector('.queue-actions');
    if (actionContainer) actions.forEach((button, index) => {
      if (index) actionContainer.appendChild(document.createTextNode(' '));
      actionContainer.appendChild(button);
    });
    if (task.error || task.cleanup_error) {
      row.title = [task.error, task.cleanup_error].filter(Boolean).join('\n');
    }
    tbody.appendChild(row);
  }
}

function renderPendingConflicts() {
  const container = $('pendingConflictList');
  if (!container) return;
  container.innerHTML = '';
  const pending = Array.isArray(state.pendingConflicts) ? state.pendingConflicts : [];
  for (const op of pending) {
    if (!op || typeof op !== 'object' || typeof op.operation_id !== 'string') continue;
    const row = document.createElement('div');
    row.className = 'pending-conflict';
    const label = document.createElement('span');
    label.textContent = t("Overwrite decision needed for: {names}", {names: (op.conflicts || []).join(', ')});
    row.appendChild(label);
    const buttons = [['overwrite', t("Overwrite")], ['skip', t("Skip")], ['rename', t("Rename")], ['cancel', t("Cancel")]];
    for (const [decision, text] of buttons) {
      if (decision === 'rename' && op.can_rename === false) continue;
      const button = document.createElement('button');
      button.className = 'btn tiny';
      button.textContent = text ?? '';
      button.addEventListener('click', () => { void decideConflict(op.operation_id, decision); });
      row.appendChild(button);
    }
    container.appendChild(row);
  }
  updateQueueTabLabel();
}

async function decideConflict(operationId: any, decision: any) {
  const result = await apiPost('/api/transfer/conflict-decision', {operation_id: operationId, decision: decision});
  if (!result || !result.success) {
    toast(errorMessage(result && result.error, t("Cannot apply the overwrite decision.")), true);
  } else if (result.cancelled) {
    toast(t("Overwrite decision cancelled."));
  } else {
    toast(tn("{count} transfer queued.", "{count} transfers queued.", result.queued || 0));
  }
  await refreshQueue();
}

async function cancelTask(id: any) { const result = await apiPost('/api/queue/cancel', { task_id: id }); if (!result.success) toast(errorMessage(result.error, t('Cannot cancel the task.')), true); await refreshQueue(); }
async function retryTask(id: any) {
  const result = await apiPost('/api/queue/retry', { task_id: id });
  if (!result || !result.success) {
    toast(errorMessage(result && result.error, t('Cannot retry failed transfers.')), true);
  }
  // A snapshot can become stale between rendering Retry and this request.
  // Refresh after a refusal as well, without automatically retrying it.
  await refreshQueue();
}
async function prioritizeTask(id: any, position: any) { await apiPost('/api/queue/priority', { task_id: id, position: position || 'top' }); await refreshQueue(); }
async function togglePause() {
  await apiPost(state.paused ? '/api/queue/resume' : '/api/queue/pause', {});
  refreshQueue();
}
async function clearFinished() { const result = await apiPost('/api/queue/clear', {}); if (!result || !result.success) toast(errorMessage(result && result.error, t('Error')), true); await refreshQueue(); }
async function cancelAllTasks() {
  // A pending overwrite decision is a transfer the user already asked for,
  // so "Cancel all" abandons those too instead of leaving them behind. The
  // list is captured first: cancelling a queued task refreshes the queue,
  // which reloads the pending decisions from the service.
  const pending = (state.pendingConflicts || [])
    .filter((op: any) => op && typeof op.operation_id === 'string');
  for (const task of state.queue) {
    if (task.status === 'Running' || task.status === 'Queued') await cancelTask(task.id);
  }
  for (const op of pending) {
    await apiPost('/api/transfer/conflict-decision', {operation_id: op.operation_id, decision: 'cancel'});
  }
  if (pending.length) await refreshQueue();
}

async function retryAllFailedTasks() {
  const res = await apiPost('/api/queue/retry', { all: true });
  if (!res || !res.success) {
    toast(errorMessage(res && res.error, t('Cannot retry failed transfers.')), true);
    return;
  }
  await refreshQueue();
  const n = res.retried || 0;
  if (n > 0) {
    toast(tn('{count} transfer retried.', '{count} transfers retried.', n, {count: n}));
  } else {
    toast(t('No failed transfers to retry.'));
  }
}

// The levels add_log() uses. One that is not here would put an unknown
// class in the markup, so it falls back to the plain one.
const LOG_LEVELS = ['info', 'error', 'cmd', 'success'];

/* The panel shows two kinds of entry: the log the backend keeps, and the
 * ones the page adds itself - an error, which used to be a popup, and the
 * answer to a command the page ran. Both are held here because the backend
 * log is fetched again every four seconds and the panel is rebuilt from it;
 * an entry that was only in the markup would be gone at the next fetch. */
let serverLogs: any[] = [];
const clientLogs: any[] = [];
let unreadErrors = 0;
let logSelecting = false;
let logsRenderPending = false;
let logCopyText = '';
let logCopyRanges: any[] = [];
let logCopying = false;
// Do not retain rendered logs in a page kept in the browser's back-forward cache.
window.addEventListener('pagehide', () => {
  serverLogs = [];
  clientLogs.length = 0;
  logCopyText = '';
  logCopyRanges = [];
  const output = $('logOutput');
  if (output) output.textContent = '';
});

function logStamp() {
  const now = new Date();
  const two = (value: any) => String(value).padStart(2, '0');
  return two(now.getHours()) + ':' + two(now.getMinutes()) + ':' + two(now.getSeconds());
}

function addClientLog(text: any, level: any) {
  const entry = { time: logStamp(), timestamp_ms: Date.now(), text: String(text), level: level };
  const last = clientLogs[clientLogs.length - 1];
  /* A poll that cannot reach the backend fails every four seconds. The
   * repeat of an entry replaces it instead of stacking up, so the panel
   * says the backend is unreachable once, with the time it last was. */
  if (last && last.text === entry.text && last.level === entry.level) {
    clientLogs[clientLogs.length - 1] = entry;
  } else {
    clientLogs.push(entry);
    if (clientLogs.length > 500) clientLogs.shift();
    if (level === 'error' && !logTabActive()) unreadErrors++;
  }
  paintUnreadErrors();
  renderLogs();
}

function logTabActive() {
  const tab = $('tabLogBtn');
  return !!tab && tab.classList.contains('active');
}

// The count on the tab is the replacement for the popup nobody was looking
// at: it says how many errors arrived while another panel was up, and it
// goes away when the person opens this one.
function paintUnreadErrors() {
  const tab = $('tabLogBtn');
  if (!tab) return;
  if (unreadErrors > 0) tab.setAttribute('data-count', String(unreadErrors));
  else tab.removeAttribute('data-count');
}

function markLogsRead() {
  unreadErrors = 0;
  paintUnreadErrors();
}

function logLine(box: any, entry: any) {
  const div = document.createElement('div');
  div.className = 'log-line';
  // The level names a style, so it is reduced to one before it is put
  // in markup: an entry that arrived with a quote in its level would
  // otherwise end the attribute and start an element of its own.
  const level = String(entry.level || 'info').replace(/[^a-z]/g, '');
  div.innerHTML = '<span class="log-time">' + escapeHtml(entry.time) + '</span> ' +
    '<span class="log-' + (LOG_LEVELS.includes(level) ? level : 'info') + '">' +
    escapeHtml(entry.text) + '</span>';
  box.appendChild(div);
}

function logSelection() {
  const box = $('logOutput');
  const selection = window.getSelection();
  if (!box || !selection || selection.isCollapsed || !selection.rangeCount) return null;
  try { return selection.getRangeAt(0).intersectsNode(box) ? selection : null; }
  catch (_: any) { return null; }
}

function renderLogs() {
  const box = $('logOutput');
  const scroller = $('tabLog');
  if (!box || !scroller) return;
  // A poll or new error must not destroy the DOM underneath a drag or an
  // existing selection. Apply the latest snapshot once selection is cleared.
  if (logSelecting || logCopying || !$('logContextMenu').hidden || logSelection()) { logsRenderPending = true; return; }
  logsRenderPending = false;
  const atBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight <= 4;
  box.innerHTML = '';
  const entries = serverLogs.concat(clientLogs).sort((a: any, b: any) => (a.timestamp_ms || 0) - (b.timestamp_ms || 0));
  for (const entry of entries) {
    if (!entry.time && entry.timestamp_ms) entry.time = new Date(entry.timestamp_ms).toLocaleTimeString();
    logLine(box, entry);
  }
  if (atBottom) scroller.scrollTop = scroller.scrollHeight;
}

function closeLogContextMenu() {
  $('logContextMenu').hidden = true;
  logCopyText = '';
  logCopyRanges = [];
  if (logsRenderPending && !logSelecting && !logCopying && !logSelection()) renderLogs();
}

let lastLogTouchAt = 0;
$('logOutput').addEventListener('mousedown', (event: any) => {
  if (event.button === 0) logSelecting = true;
});
$('logOutput').addEventListener('touchstart', () => {
  lastLogTouchAt = Date.now();
  logSelecting = true;
}, { passive: true });
function finishLogDrag() {
  if (!logSelecting) return;
  logSelecting = false;
  if (logsRenderPending && !logSelection()) renderLogs();
}
document.addEventListener('mouseup', finishLogDrag);
document.addEventListener('touchend', () => {
  lastLogTouchAt = Date.now();
  finishLogDrag();
}, { passive: true });
document.addEventListener('touchcancel', () => {
  lastLogTouchAt = Date.now();
  finishLogDrag();
}, { passive: true });
window.addEventListener('blur', finishLogDrag);
document.addEventListener('selectionchange', () => {
  if (logsRenderPending && !logSelecting && !logSelection()) renderLogs();
});
$('logOutput').addEventListener('contextmenu', (event: any) => {
  const line = (event.target as any)?.closest && (event.target as any)?.closest('.log-line');
  if (!line || !$('logOutput').contains(line)) return;
  // Touch long-press on Android opens native draggable selection handles and
  // the system Copy/Select All bar; stealing focus with the custom menu
  // freezes the initial selection anchor.
  if (Date.now() - lastLogTouchAt < 1000 || (event.sourceCapabilities && event.sourceCapabilities.firesTouchEvents)) {
    return;
  }
  event.preventDefault();
  const selection = logSelection();
  logCopyRanges = selection ? Array.from({ length: selection.rangeCount }, (_, i) => selection.getRangeAt(i).cloneRange()) : [];
  let selected = '';
  try {
    if (selection && selection.getRangeAt(0).intersectsNode(line)) selected = selection.toString();
  } catch (_: any) { /* use the clicked line */ }
  const time = line.querySelector('.log-time');
  const message = line.lastElementChild;
  logCopyText = selected || [time && time.textContent, message && message.textContent].filter(Boolean).join(' ');
  const menu = $('logContextMenu');
  menu.hidden = false;
  // Measure after showing so the menu stays inside the viewport at the edges.
  menu.style.left = Math.max(0, Math.min(event.clientX, window.innerWidth - menu.offsetWidth)) + 'px';
  menu.style.top = Math.max(0, Math.min(event.clientY, window.innerHeight - menu.offsetHeight)) + 'px';
  menu.querySelector('button').focus();
});
const paneContextState: Record<string, any> = { side: 'local' };

function closePaneContextMenu() {
  const menu = $('paneContextMenu');
  if (menu) menu.hidden = true;
}

function openPaneContextMenu(side: any, event: any) {
  if (Date.now() - lastLogTouchAt < 1000 || (event.sourceCapabilities && event.sourceCapabilities.firesTouchEvents)) {
    return;
  }
  event.preventDefault();
  closeMenus();
  closeLogContextMenu();
  focusPane(side);
  paneContextState.side = side;
  const pane = state[side];
  const row = event.target && (event.target as any)?.closest ? (event.target as any)?.closest('tr[data-name]') : null;
  if (row && row.dataset.name) {
    const clickedName = row.dataset.name;
    if (!pane.selection.has(clickedName)) {
      pane.selection.clear();
      pane.selection.add(clickedName);
      pane.lastClicked = clickedName;
      if (appShell) appShell.setSelection(side, [clickedName]);
      renderPane(side);
    }
  }
  const count = pane.selection.size;
  const names = selectedNames(side);
  const singleEntry = count === 1 ? pane.entries.find((e: any) => e.name === names[0]) : null;
  const hasFile = names.some(n => {
    const ent = pane.entries.find((e: any) => e.name === n);
    return ent && !ent.is_dir;
  });
  const remoteDisconnected = side === 'remote' && (!activeTab() || !activeTab().connected);
  if ($('paneCtxOpenBtn')) $('paneCtxOpenBtn').disabled = count !== 1 || remoteDisconnected;
  if ($('paneCtxViewBtn')) $('paneCtxViewBtn').disabled = !(singleEntry && !singleEntry.is_dir) || remoteDisconnected;
  if ($('paneCtxEditBtn')) $('paneCtxEditBtn').disabled = !(singleEntry && !singleEntry.is_dir) || remoteDisconnected;
  if ($('paneCtxCopyBtn')) $('paneCtxCopyBtn').disabled = count === 0 || remoteDisconnected;
  if ($('paneCtxMoveBtn')) $('paneCtxMoveBtn').disabled = count === 0 || remoteDisconnected;
  if ($('paneCtxNewFileBtn')) $('paneCtxNewFileBtn').disabled = remoteDisconnected;
  if ($('paneCtxMkdirBtn')) $('paneCtxMkdirBtn').disabled = remoteDisconnected;
  if ($('paneCtxRenameBtn')) $('paneCtxRenameBtn').disabled = count !== 1 || remoteDisconnected;
  if ($('paneCtxDuplicateBtn')) $('paneCtxDuplicateBtn').disabled = !(singleEntry && !singleEntry.is_dir) || remoteDisconnected;
  if ($('paneCtxRightsBtn')) {
    $('paneCtxRightsBtn').style.display = '';
    $('paneCtxRightsBtn').disabled = count === 0 || remoteDisconnected;
  }
  if ($('paneCtxPropsBtn')) $('paneCtxPropsBtn').disabled = count === 0 || remoteDisconnected;
  if ($('paneCtxChecksumBtn')) $('paneCtxChecksumBtn').disabled = !hasFile || remoteDisconnected;
  if ($('paneCtxCustomCmdBtn')) $('paneCtxCustomCmdBtn').disabled = remoteDisconnected;
  if ($('paneCtxCopyPathBtn')) $('paneCtxCopyPathBtn').disabled = remoteDisconnected && !pane.path;
  if ($('paneCtxDeleteBtn')) $('paneCtxDeleteBtn').disabled = count === 0 || remoteDisconnected;

  const menu = $('paneContextMenu');
  if (!menu) return;
  menu.hidden = false;
  menu.style.left = Math.max(0, Math.min(event.clientX || 0, window.innerWidth - menu.offsetWidth)) + 'px';
  menu.style.top = Math.max(0, Math.min(event.clientY || 0, window.innerHeight - menu.offsetHeight)) + 'px';
  const firstEnabled = menu.querySelector('button:not([disabled])');
  if (firstEnabled) firstEnabled.focus();
}

function paneContextAction(fn: any) {
  closePaneContextMenu();
  if (typeof fn === 'function') fn();
}

function paneContextOpen() {
  const side = paneContextState.side;
  closePaneContextMenu();
  focusPane(side);
  const names = selectedNames(side);
  if (names.length !== 1) return;
  const entry = state[side].entries.find((e: any) => e.name === names[0]);
  if (entry) void openEntry(side, entry);
}

function paneContextTransfer(isMove: any) {
  const side = paneContextState.side;
  closePaneContextMenu();
  focusPane(side);
  if (isMove) void moveToOtherPane();
  else void copyToOtherPane();
}

async function copyTextToClipboard(text: any) {
  return SSHBossCore.copyTextToClipboard(text, window);
}

async function paneContextCopyPath() {
  const side = paneContextState.side;
  closePaneContextMenu();
  const pane = state[side];
  if (!pane) return;
  const names = selectedNames(side);
  const paths = names.length
    ? names.map((name: any) => joinPath(pane.path, name, side === 'remote'))
    : [pane.path || '/'];
  const text = paths.join('\n');
  const ok = await copyTextToClipboard(text);
  toast(ok ? t('Copied to the clipboard.') : t('Cannot copy to the clipboard.'), !ok);
}

document.addEventListener('mousedown', event => {
  if (!$('logContextMenu').contains(event.target as any)) closeLogContextMenu();
  if ($('paneContextMenu') && !$('paneContextMenu').contains(event.target as any)) closePaneContextMenu();
});
document.addEventListener('keydown', event => {
  if ((document.body && document.body.classList.contains('terminal-only')) || terminalWindowId()) return;
  if (event.key === 'Escape' && !$('logContextMenu').hidden) {
    closeLogContextMenu();
    event.preventDefault();
    event.stopImmediatePropagation();
    return;
  }
  if (event.key === 'Escape' && $('paneContextMenu') && !$('paneContextMenu').hidden) {
    closePaneContextMenu();
    event.preventDefault();
    event.stopImmediatePropagation();
  }
}, true);

async function copyLogContext() {
  const text = logCopyText;
  const ranges = logCopyRanges;
  logCopying = true;
  closeLogContextMenu();
  if (!text) { logCopying = false; if (logsRenderPending) renderLogs(); return; }
  const copied = await copyTextToClipboard(text);
  const selection = window.getSelection();
  if (selection && ranges.length) {
    selection.removeAllRanges();
    for (const range of ranges) selection.addRange(range);
  }
  logCopying = false;
  if (logsRenderPending && !logSelection()) renderLogs();
  toast(copied ? t('Copied to the clipboard.') : t('Copy failed — select the log text and copy it manually.'), !copied);
}

async function refreshLogs() {
  const data = await apiGet('/api/logs');
  if (!data) return;
  // The same shape check the queue and the listings make: this runs on a
  // timer, and a null list or a null entry threw out of it every four
  // seconds with nothing on screen to say so.
  serverLogs = Array.isArray(data.logs)
    ? data.logs.filter((entry: any) => entry && typeof entry === 'object')
    : [];
  renderLogs();
}

let cliInputController: any = null;

function focusCliInput() {
  const input = $('cliInput');
  if (input && typeof input.focus === 'function') {
    try { input.focus({ preventScroll: true }); } catch (_: any) { try { input.focus(); } catch (__: any) {} }
  }
}

function handleCliSurfaceClick(event: any) {
  if (event && event.target && (event.target as any)?.closest && (event.target as any)?.closest('button, input, a')) return;
  if (window.getSelection && String(window.getSelection())) return;
  focusCliInput();
}

function clearCliConsole() {
  const output = $('cliOutput');
  if (output) output.textContent = '';
  if (activeDockTab === 'cli') focusCliInput();
}

async function execCliCommand() {
  const input = $('cliInput');
  const command = input.value.trim();
  if (!command) return;
  if (cliInputController) cliInputController.recordCommand(command);
  input.value = '';
  if (command === 'clear' || command === 'cls') {
    clearCliConsole();
    return;
  }
  const output = $('cliOutput');
  output.textContent += '\nsshboss> ' + command + '\n';
  const result = await apiPost('/api/command/exec', {
    command: command,
    tab: tabId(),
    local_dir: state.local.path
  });
  output.textContent += (result.stdout || '') + (result.stderr || '');
  if (!result.success) output.textContent += t("\n(exit code {code})", {code: result.exit_code});
  output.textContent += '\n';
  output.scrollTop = output.scrollHeight;
  // 'cd' and 'lcd' move the panes of this tab (including local-only tabs
  // and sessions where no remote tab is open).
  await refreshStatus();
  if (result && typeof result.local_dir === 'string' && result.local_dir) {
    state.local.path = result.local_dir;
  }
  if (result && typeof result.remote_dir === 'string' && result.remote_dir) {
    state.remote.path = result.remote_dir;
  }
  if (/^\s*lcd\b/i.test(command)) await loadLocal(state.local.path);
  else await refreshPanes(null);
}

/* One terminal, and where it is shown.
 *
 * A desktop terminal opens in its own OS window, so it can be alt-tabbed to,
 * moved to another screen, and kept beside the file panes while those stay
 * where they were. That window is the same page with `terminal=<id>` in it,
 * which is why the page has to open it rather than draw it: a modal inside
 * this window cannot be a separate window.
 *
 * Android has no OS windows to open, so the same terminal is drawn into the
 * modal instead, through the shared renderer. Neither path emulates
 * anything: the VT stream is parsed once, in Rust, and both windows paint
 * the frames it produces. */
let embeddedTerminal: any = null;
const moshSetupState: Record<string, any> = {
  generation: 0,
  tabId: null,
  host: '',
  port: 22,
  moshPort: '',
  returnToMonitor: false,
  initialCommand: null,
  data: null,
  defaultScript: '',
  savedScript: '',
  isCustom: false,
};

function normalizeScriptText(raw: any) {
  return SSHBossCore.normalizeScriptText(raw);
}

function utf8ToBase64(text: any) {
  return SSHBossCore.utf8ToBase64(text);
}

function setScriptEditorValue(id: any, text: any) {
  SSHBossCore.writeScriptEditorValue($(id), text);
}

function getScriptEditorValue(id: any) {
  return SSHBossCore.readScriptEditorValue($(id));
}

function updateMoshScriptToolbarState() {
  const toolbar = SSHBossCore.installerScriptToolbarState(
    getScriptEditorValue('moshScript'), moshSetupState, t);
  const stateEl = $('moshScriptState');
  const saveBtn = $('moshSaveScriptBtn');
  const resetBtn = $('moshResetScriptBtn');
  if (stateEl) stateEl.textContent = toolbar.message;
  if (saveBtn) saveBtn.disabled = toolbar.saveDisabled;
  if (resetBtn) resetBtn.disabled = toolbar.resetDisabled;
}

function onMoshScriptInput() {
  const el = $('moshScript');
  if (el) el.textContent = el.value;
  updateMoshScriptToolbarState();
}

async function saveCustomMoshScript() {
  const script = getScriptEditorValue('moshScript');
  const saved = await SSHBossCore.requestInstallerScriptSave(
    script,
    () => apiPost('/api/mosh/install-script', { script }),
    { t, errorMessage, toast },
  );
  if (!saved) return false;
  const { data, script: resolved } = saved;
  moshSetupState.savedScript = resolved;
  moshSetupState.defaultScript = normalizeScriptText(data.default_install_script || moshSetupState.defaultScript || resolved);
  moshSetupState.isCustom = !!data.is_custom;
  if (moshSetupState.data) moshSetupState.data.install_script = resolved;
  setScriptEditorValue('moshScript', resolved);
  updateMoshScriptToolbarState();
  toast(moshSetupState.isCustom ? t('Custom installer script saved.') : t('Default installer script restored.'));
  return true;
}

async function resetCustomMoshScript() {
  try {
    const data = await apiPost('/api/mosh/install-script', { reset: true });
    const resolved = normalizeScriptText((data && data.install_script) || moshSetupState.defaultScript || '');
    if (data && data.success) {
      moshSetupState.savedScript = resolved;
      moshSetupState.defaultScript = normalizeScriptText(data.default_install_script || resolved);
      moshSetupState.isCustom = false;
      if (moshSetupState.data && resolved) moshSetupState.data.install_script = resolved;
      setScriptEditorValue('moshScript', resolved);
      updateMoshScriptToolbarState();
      toast(t('Default installer script restored.'));
      return true;
    }
    if (moshSetupState.defaultScript) {
      setScriptEditorValue('moshScript', moshSetupState.defaultScript);
      updateMoshScriptToolbarState();
    }
    return false;
  } catch (_: any) {
    if (moshSetupState.defaultScript) {
      setScriptEditorValue('moshScript', moshSetupState.defaultScript);
      updateMoshScriptToolbarState();
    }
    return false;
  }
}

function terminalTitleOf(tab: any, isMosh: any = false) {
  if (isMosh) {
    return tab && tab.name ? `${tab.name} — Mosh` : t('Mosh Terminal');
  }
  return tab && tab.name ? `${tab.name} — Terminal` : 'Terminal';
}

async function presentMoshSetupModal(tab: any, payload: any, returnToMonitor: any = false, initialCommand: any = null, opts: any = {}) {
  const gen = ++moshSetupState.generation;
  let script = (payload && payload.install_script) || '';
  let defaultScript = (payload && payload.default_install_script) || '';
  let isCustom = !!(payload && payload.is_custom);
  if (!script) {
    const fetched = await apiGet('/api/mosh/install-script');
    if (gen !== moshSetupState.generation) return;
    if (fetched && fetched.install_script) {
      script = fetched.install_script;
      defaultScript = fetched.default_install_script || script;
      isCustom = !!fetched.is_custom;
    }
  }
  const host = (payload && payload.host) || (tab.session && tab.session.host) || '';
  const port = (payload && payload.port) || (tab.session && tab.session.port) || 22;
  const moshPort = (payload && payload.mosh_port) || opts.moshPort || (tab.session && tab.session.mosh_port) || '';
  const normalized = Object.assign({}, payload || {}, { install_script: script, host, port });
  moshSetupState.tabId = tab.id;
  moshSetupState.host = host;
  moshSetupState.port = port;
  moshSetupState.moshPort = moshPort;
  moshSetupState.returnToMonitor = !!returnToMonitor;
  moshSetupState.initialCommand = initialCommand || null;
  moshSetupState.data = normalized;
  moshSetupState.savedScript = normalizeScriptText(script);
  moshSetupState.defaultScript = normalizeScriptText(defaultScript || script);
  moshSetupState.isCustom = isCustom;

  setScriptEditorValue('moshScript', script);
  updateMoshScriptToolbarState();
  $('moshScriptDetails').open = true;
  const reason = (payload && (payload.reason || payload.error)) || t('Mosh server (mosh-server) was not found on the server.');
  $('moshSetupStatus').textContent = reason;
  $('moshSetupPromptTitle').textContent = t('Not available');
  const canInstall = !!(normalized.via_ssh && normalized.can_install && script);
  $('moshInstallBtn').disabled = !canInstall;
  $('moshOpenBtn').disabled = true;
  $('moshInstallStatus').textContent = '';
  $('moshSetupPromptBody').textContent = reason + (canInstall
    ? '\n\n' + t('Install Mosh server (mosh) using the configured system repositories? A terminal will open for sudo authorization. Review the script before installing.')
    : '');
  $('moshSetupPrompt').style.display = 'block';
  openModal('moshSetupModal');
}

async function checkMoshServer() {
  const tab = (state.tabs || []).find((item: any) => item.id === moshSetupState.tabId && item.connected);
  if (!tab || !tab.session || tab.session.host !== moshSetupState.host) {
    moshSetupState.data = null;
    $('moshInstallBtn').disabled = true;
    $('moshOpenBtn').disabled = true;
    $('moshSetupStatus').textContent = t('Not connected.');
    return;
  }
  const gen = ++moshSetupState.generation;
  moshSetupState.data = null;
  $('moshInstallBtn').disabled = true;
  $('moshOpenBtn').disabled = true;
  $('moshSetupStatus').textContent = t('Checking…');
  try {
    const checkBody: Record<string, any> = { tab: tab.id };
    if (moshSetupState.moshPort) checkBody.mosh_port = moshSetupState.moshPort;
    const data = await apiPost('/api/mosh/check', checkBody);
    if (gen !== moshSetupState.generation) return;
    moshSetupState.data = data;
    if (data && data.install_script) {
      moshSetupState.savedScript = normalizeScriptText(data.install_script);
      moshSetupState.defaultScript = normalizeScriptText(data.default_install_script || data.install_script);
      moshSetupState.isCustom = !!data.is_custom;
      setScriptEditorValue('moshScript', data.install_script);
      updateMoshScriptToolbarState();
    }
    if (data && data.success && data.available) {
      $('moshSetupStatus').textContent = t('Mosh server (mosh-server) is installed on {host} — ready to open.', {host: data.host || moshSetupState.host});
      $('moshSetupPrompt').style.display = 'none';
      $('moshOpenBtn').disabled = false;
    } else {
      const reason = (data && (data.reason || data.error)) || t('Mosh server (mosh-server) was not found on the server.');
      $('moshSetupStatus').textContent = reason;
      const canInstall = !!(data && data.success && data.checked && data.via_ssh && data.can_install && data.install_script);
      $('moshInstallBtn').disabled = !canInstall;
      if (canInstall) $('moshScriptDetails').open = true;
      $('moshSetupPromptTitle').textContent = t('Not available');
      $('moshSetupPromptBody').textContent = reason + (canInstall
        ? '\n\n' + t('Install Mosh server (mosh) using the configured system repositories? A terminal will open for sudo authorization. Review the script before installing.')
        : '');
      $('moshSetupPrompt').style.display = 'block';
    }
  } catch (e: any) {
    $('moshSetupStatus').textContent = t('Cannot reach the SSHBoss backend: {error}', {error: String(e)});
  }
}

async function installMoshOnServer() {
  const previous = moshSetupState.data;
  const tab = (state.tabs || []).find((item: any) => item.id === moshSetupState.tabId && item.connected);
  if (!tab || !tab.session || tab.session.host !== moshSetupState.host ||
      !previous || !previous.via_ssh || !previous.can_install || previous.available || !previous.install_script) {
    $('moshInstallBtn').disabled = true;
    return false;
  }
  // Never start an installer while its preview is collapsed; reopen it so
  // the user inspects or edits the exact script first.
  if (!$('moshScriptDetails').open) {
    if (!getScriptEditorValue('moshScript')) {
      setScriptEditorValue('moshScript', previous.install_script);
    }
    $('moshScriptDetails').open = true;
    updateMoshScriptToolbarState();
    return false;
  }
  const script = getScriptEditorValue('moshScript');
  if (!script.trim() || script.includes('\0')) {
    $('moshInstallStatus').textContent = t('Installer script must not be empty.');
    return false;
  }
  $('moshInstallStatus').textContent = '';
  $('moshInstallBtn').disabled = true;
  const command = SSHBossCore.base64ShellCommand(script);
  closeModal('moshSetupModal');
  const opened = await openTerminal(tab.id, false, command, { forceSsh: true });
  if (opened) {
    toast(t('Follow the installer in the terminal, then check the server again.'));
  } else {
    openModal('moshSetupModal');
    $('moshInstallBtn').disabled = false;
  }
  return opened;
}

function copyMoshScript() {
  void SSHBossCore.copyScriptToClipboard(getScriptEditorValue('moshScript'), {
    doc: document, toast, t,
  });
}

async function fallbackMoshToSshTerminal() {
  const tabId = moshSetupState.tabId;
  const ret = moshSetupState.returnToMonitor;
  const cmd = moshSetupState.initialCommand;
  closeModal('moshSetupModal');
  return await openTerminal(tabId, ret, cmd, { forceSsh: true });
}

async function retryOpenMoshTerminal() {
  const tabId = moshSetupState.tabId;
  const ret = moshSetupState.returnToMonitor;
  const cmd = moshSetupState.initialCommand;
  const moshPort = moshSetupState.moshPort;
  closeModal('moshSetupModal');
  return await openTerminal(tabId, ret, cmd, { mosh: true, moshPort });
}

let openingTerminalInProgress = false;
let restoringInPageTerminal = false;

async function openTerminal(targetTab: any = null, returnToMonitor: any = false, initialCommand: any = null, options: any = null) {
  const tab = (targetTab === null || targetTab === undefined || typeof targetTab === 'object')
    ? activeTab()
    : state.tabs.find(candidate => candidate.id === targetTab);
  if (!tab || !tab.connected) { toast(t("Not connected."), true); return false; }
  const opts = options && typeof options === 'object' ? options : {};
  const openPayload: Record<string, any> = { tab: tab.id, cols: 100, rows: 30 };
  if (opts.forceSsh === true) openPayload.force_ssh = true;
  else if (typeof opts.mosh === 'boolean') openPayload.mosh = opts.mosh;
  if (typeof opts.moshPort === 'string' && opts.moshPort.trim()) openPayload.mosh_port = opts.moshPort.trim();
  openingTerminalInProgress = true;
  let result;
  try {
    result = await apiPost('/api/session/terminal', openPayload);
  } finally {
    openingTerminalInProgress = false;
  }
  if (!result.success) {
    if (result.mosh_missing) {
      await presentMoshSetupModal(tab, result, returnToMonitor, initialCommand, opts);
      return false;
    }
    toast(errorMessage(result.error, t("Cannot open a terminal.")), true);
    return false;
  }
  const isMosh = result.transport === 'mosh';
  closeTerminal();
  const sendInitialCommand = async () => {
    if (!initialCommand) return true;
    const sent = await apiPost('/api/terminal/input', { terminal: result.terminal, data: utf8ToBase64(initialCommand + '\n') });
    if (!sent.success) toast(errorMessage(sent.error, t("The terminal session ended.")), true);
    return !!sent.success;
  };
  if (terminalTouchExtras()) {
    if (!openTerminalInPage(result.terminal, tab, returnToMonitor, isMosh)) {
      await apiPost('/api/terminal/close', { terminal: result.terminal });
      toast(t("Cannot open a terminal."), true);
      return false;
    }
    return await sendInitialCommand();
  }
  // Desktop terminals must be independent OS windows. Never replace a
  // failed or unavailable window bridge with a non-resizable in-page modal.
  try {
    const invoker = window.SSHBossCore && window.SSHBossCore.nativeInvoker
      ? window.SSHBossCore.nativeInvoker()
      : null;
    if (!invoker) throw new Error('The native window bridge is unavailable.');
    const opened = await invoker.invoke('sshboss_open_terminal_window', {
      terminal: result.terminal,
      title: terminalTitleOf(tab, isMosh),
      cols: result.cols || 100,
      rows: result.rows || 30
    });
    if (!opened || typeof (opened as any).label !== 'string' || !(opened as any).label.trim()) {
      throw new Error('The native host returned no window label.');
    }
  } catch (error: any) {
    // The shell was opened before the window; release it on every failed
    // desktop launch, including missing bridge and malformed host response.
    const closed = await apiPost('/api/terminal/close', { terminal: result.terminal });
    const detail = String(error) + (!closed.success ? '\n' + errorMessage(closed.error, t("Cannot close the terminal session.")) : '');
    toast(errorMessage(detail, t("Cannot open a separate terminal window.")), true);
    return false;
  }
  if (appShell) appShell.setTerminalFocused(false);
  blurTerminalControl();
  // A separate window does not close the monitor's in-page modal, so there
  // is no modal-close callback to resume a paused monitor.
  if (returnToMonitor && serverMonitor && serverMonitor.isOpen) serverMonitor.resume();
  return await sendInitialCommand();
}

/* Android draws the terminal in the page because it cannot open an OS
 * window. The extra-keys row supplies keys missing from a phone keyboard;
 * desktop terminals always use an independent native window instead. */
function terminalTouchExtras() {
  const caps = hostCaps();
  return SSHBossCore.isAndroidHost(caps);
}

const terminalFontStore = SSHBossCore.createTerminalFontStore();
function terminalFontStorage() {
  try { return window.localStorage; } catch (_: any) { return null; }
}
function readTerminalFontSize() {
  const fallback = (window.SSHBossCore && Number.isFinite(window.SSHBossCore.DEFAULT_TERMINAL_FONT_SIZE))
    ? window.SSHBossCore.DEFAULT_TERMINAL_FONT_SIZE : 11;
  return SSHBossCore.readTerminalFontSize(terminalFontStore, terminalFontStorage(), fallback);
}

function saveTerminalFontSize(size: any) {
  SSHBossCore.saveTerminalFontSize(terminalFontStore, size, terminalFontStorage());
}

function openTerminalInPage(terminal: any, _tab: any, returnToMonitor: any, isMosh: any = false) {
  const screen = $('terminalScreen');
  const modal = $('terminalModal');
  if (!screen || !modal || !window.SSHBossCore || !window.SSHBossCore.TerminalWindow) return false;
  const touchExtras = terminalTouchExtras();
  modal.classList.toggle('terminal-fullscreen', touchExtras);
  screen.innerHTML = '';
  const defaultHeader = isMosh ? t('Mosh Terminal') : t('Terminal');
  const modalHeader = modal.querySelector('.modal-header span');
  if (modalHeader) modalHeader.textContent = defaultHeader;
  // The modal and extra-keys bar have to be in their final layout before the
  // renderer measures its container: a terminal measured inside a display:none
  // or padded box under-reports its width and height to the remote PTY.
  openModal('terminalModal');
  const view = window.SSHBossCore.terminalWindow({
    container: screen,
    fontSize: readTerminalFontSize(),
    terminal,
    transport: (window.SSHBossTransport || transportShim()) as CoreTypes.TransportClient,
    extraKeysElement: touchExtras ? $('terminalExtraKeys') : null,
    /* Android's terminal is a canvas, which cannot raise a soft keyboard
     * on its own. The keyboard attachment makes the shell usable. */
    keyboard: touchExtras,
    onModes: modes => {
      // The extra-keys row's arrows follow the screen: `vi` and `less` ask
      // for application-cursor mode and expect ESC O A, not ESC [ A.
      if (appShell) appShell.setApplicationCursor(modes.app_cursor);
    },
    onSelection: () => syncTerminalSelectionBar(),
    onClipboardError: () => toast(t('Cannot access the clipboard.'), true),
    onTitle: title => {
      const header = $('terminalModal').querySelector('.modal-header span');
      if (header) header.textContent = (title && title.trim()) || defaultHeader;
    },
    onEnded: reason => {
      embeddedTerminal = null;
      syncForegroundService();
      if (appShell) appShell.setTerminalFocused(false);
      toast(reason ? errorMessage(reason, t("The terminal session ended.")) : t("The terminal session ended."), true);
      closeModal('terminalModal');
      /* The shell and this tab's session run over one connection, so a shell
       * that ended because the server went away took the session with it -
       * and the backend said so while answering the frame that reported the
       * ending. Asking now is what puts "disconnected" on the badge by the
       * time the modal is gone instead of up to fifteen seconds later. */
      void refreshStatus();
      if (returnToMonitor && serverMonitor && serverMonitor.isOpen) serverMonitor.resume();
    }
  });
  embeddedTerminal = { view, returnToMonitor, extras: touchExtras, isMosh };
  syncForegroundService();
  if (appShell) appShell.setTerminalFocused(true);
  // A new terminal has no selection, and the row it needs is the one a
  // previous terminal may have hidden. Syncing here is what makes the row
  // follow the terminal it belongs to rather than the last one.
  syncTerminalSelectionBar();
  view.start().then(started => {
    if (!started && embeddedTerminal && embeddedTerminal.view === view) {
      embeddedTerminal = null;
      syncForegroundService();
      if (appShell) appShell.setTerminalFocused(false);
      closeModal('terminalModal');
    }
  });
  return true;
}

/* Reattach a surviving backend terminal if Android recreated the Activity or
 * reloaded the WebView while the foreground service kept `TerminalRegistry`
 * alive in the Rust process. */
async function restoreOpenInPageTerminal() {
  if (!terminalTouchExtras() || embeddedTerminal || openingTerminalInProgress || restoringInPageTerminal) {
    return false;
  }
  restoringInPageTerminal = true;
  try {
    const data = await apiGet('/api/terminal/list');
    if (!terminalTouchExtras() || embeddedTerminal || openingTerminalInProgress) {
      return false;
    }
    const list = data && Array.isArray(data.terminals) ? data.terminals : [];
    const alive = list.filter((item: any) =>
      item && typeof item === 'object' && item.alive === true &&
      item.terminal !== undefined && item.terminal !== null && String(item.terminal).length > 0);
    if (!alive.length) return false;
    const chosen = alive.find((item: any) => item.tab === state.activeTab) || alive[alive.length - 1];
    const tab = state.tabs.find(candidate => candidate.id === chosen.tab)
      || activeTab()
      || { id: chosen.tab, name: chosen.title || '' };
    const attached = openTerminalInPage(chosen.terminal, tab, false, chosen.transport === 'mosh');
    if (attached && typeof chosen.title === 'string' && chosen.title.trim()) {
      const header = $('terminalModal') && $('terminalModal').querySelector('.modal-header span');
      if (header) header.textContent = chosen.title.trim();
    }
    return attached;
  } finally {
    restoringInPageTerminal = false;
  }
}

/* The Android extra-key row: the soft keyboard has no Esc, Ctrl or arrows,
 * and the shared controller already encodes them. */
/* A long-press selection is open: offer to copy it. The bar is inside the
 * terminal modal, so it disappears with the terminal it belongs to. */
function syncTerminalSelectionBar() {
  const bar = $('terminalSelectionBar');
  if (!bar) return;
  const extras = !!(embeddedTerminal && embeddedTerminal.extras);
  const open = !!(embeddedTerminal && embeddedTerminal.view && embeddedTerminal.view.selection);
  bar.hidden = !open || !extras;
  /* The key row belongs to a touch host only, and to an open terminal
   * there. Hiding it when no terminal asks is not only about a selection:
   * the row types into a shell, and there is no shell once the terminal is
   * closed, and a desktop never asked for the row at all. */
  const keys = $('terminalExtraKeys');
  if (keys) keys.hidden = open || !extras;
}

function blurTerminalControl() {
  const active = document.activeElement;
  if (active && typeof (active as HTMLElement).blur === 'function' && active !== document.body &&
      (!active.classList || !active.classList.contains('terminal-input'))) {
    try { (active as HTMLElement).blur(); } catch (_: any) {}
  }
}

function showTerminalCopyHelp() {
  const modal = $('terminalHelpModal');
  if (!modal) {
    alert(t('Select text with the mouse to copy it automatically. On a touchscreen, select and release to copy. Right-click or press Ctrl+V to paste. Copy All Text includes retained scrollback.'));
    return;
  }
  modal.classList.remove('modal-closed');
  openModal('terminalHelpModal');
}

function focusActiveTerminal() {
  if (embeddedTerminal && embeddedTerminal.view && !terminalTouchExtras() &&
      typeof embeddedTerminal.view.focus === 'function') {
    embeddedTerminal.view.focus();
    return;
  }
  const windowCanvas = document.querySelector('#terminalWindowScreen canvas.terminal-canvas');
  if (windowCanvas && typeof (windowCanvas as HTMLElement).focus === 'function') {
    try { (windowCanvas as HTMLElement).focus({ preventScroll: true }); } catch (_: any) { try { (windowCanvas as HTMLElement).focus(); } catch (__: any) {} }
  }
}

function closeTerminalHelp() {
  const modal = $('terminalHelpModal');
  if (modal) modal.classList.remove('open');
  blurTerminalControl();
  focusActiveTerminal();
}

function changeTerminalTextSize(delta: any) {
  const step = delta < 0 ? -1 : (delta > 0 ? 1 : 0);
  if (!step) return;
  const view = embeddedTerminal && embeddedTerminal.view;
  if (view) {
    const next = view.changeTextSize(step);
    saveTerminalFontSize(next);
  }
  blurTerminalControl();
  focusActiveTerminal();
}

/* Both copy buttons share this body: fetch the text from the requested
 * view, toast the same success/empty/failure messages, and refresh the
 * selection bar only when a selection was the source. */
async function copyTerminalText(source: any) {
  const view = embeddedTerminal && embeddedTerminal.view;
  if (source === 'all') {
    blurTerminalControl();
    focusActiveTerminal();
  }
  if (!view) return;
  try {
    const text = await (source === 'all' ? view.copyAllText() : view.copySelection());
    toast(text ? t('Copied to the clipboard.') : t('There is no terminal text to copy.'), !text);
  } catch (_: any) {
    toast(t('Cannot copy terminal text to the clipboard.'), true);
  } finally {
    if (source === 'selection') syncTerminalSelectionBar();
  }
}

async function copyTerminalAllText() {
  await copyTerminalText('all');
}

async function copyTerminalSelection() {
  await copyTerminalText('selection');
}

async function clearTerminalSelection() {
  const view = embeddedTerminal && embeddedTerminal.view;
  if (view) await view.clearSelection();
  syncTerminalSelectionBar();
}

/* The extra-keys row and the soft keyboard both end up here. Declared once:
 * a duplicate would be silently replaced by whichever came last, and the row
 * would send to a terminal that does not exist. */
function sendTerminalBytes(data: any) {
  if (embeddedTerminal && embeddedTerminal.view) {
    embeddedTerminal.view.write(data);
    return;
  }
  toast(t('Open a terminal first.'), true);
}


function closeTerminal() {
  const state = embeddedTerminal;
  embeddedTerminal = null;
  if ($('terminalHelpModal')) $('terminalHelpModal').classList.remove('open');
  syncForegroundService();
  syncTerminalSelectionBar();
  if (appShell) appShell.setTerminalFocused(false);
  if (!state) return;
  closeModal('terminalModal');
  /* Closes the shell, not just the picture of it.
   *
   * `stop` detaches this window; the remote PTY lives on the server until
   * something closes it. Every close therefore left a shell running on the
   * far side for as long as the app was open - holding its SSH channel and
   * a process - until the tab was disconnected. `close` sends the close and
   * then stops, so closing a terminal actually ends it. It is also safe when
   * the session already ended by itself: a second close is answered the
   * same and the session knows it is gone. */
  void (typeof state.view.close === 'function'
    ? state.view.close().catch(() => {
        // A shell that is already gone is the same outcome, and `stop` still
        // has to run so the modal is not left painting it.
        state.view.stop();
      })
    : Promise.resolve(state.view.stop()));
  // The monitor pauses while its shell is open, because a shell and a
  // sampling loop on one connection make each other slow. Closing the shell
  // is what resumes it - whether the person closed it or the shell ended.
  if (state.returnToMonitor && serverMonitor && serverMonitor.isOpen) serverMonitor.resume();
}

/* Typing in the in-page terminal. A desktop terminal window has its own
 * document and its own listener; this one only exists for the modal. */
document.addEventListener('keydown', event => {
  if ((document.body && document.body.classList.contains('terminal-only')) || terminalWindowId()) return;
  if ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open')) {
    if (event.key === 'Escape') {
      event.preventDefault();
      closeTerminalHelp();
    }
    return;
  }
  if (!embeddedTerminal || !embeddedTerminal.view || event.defaultPrevented) return;
  if (!$('terminalModal') || !$('terminalModal').classList.contains('open')) return;
  if (event.target && (event.target as any)?.closest && (event.target as any)?.closest('.modal-header, .modal-footer, #terminalSelectionBar') &&
      ['Enter', ' ', 'Tab'].includes(event.key)) return;
  const key = typeof event.key === 'string' ? event.key.toLowerCase() : '';
  if (event.ctrlKey && !event.metaKey && !event.altKey && key === 'c' &&
      (event.shiftKey || embeddedTerminal.view.selection)) {
    event.preventDefault();
    void copyTerminalSelection();
    return;
  }
  if (event.ctrlKey && key === 'c' && window.getSelection && String(window.getSelection())) return;
  /* When the soft-keyboard <textarea class="terminal-input"> holds focus,
   * TerminalInput handles its own keydown and sends printable text through
   * its `input` and `compositionend` events so characters are not sent twice. */
  if (event.target && (event.target as any)?.classList && (event.target as any)?.classList.contains('terminal-input')) return;
  if (embeddedTerminal.view.handleKey(event)) return;
});
document.addEventListener('paste', event => {
  if ((document.body && document.body.classList.contains('terminal-only')) || terminalWindowId()) return;
  if ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open')) return;
  if (!embeddedTerminal || !embeddedTerminal.view || event.defaultPrevented) return;
  if (!$('terminalModal') || !$('terminalModal').classList.contains('open')) return;
  if (event.target && (event.target as any)?.classList && (event.target as any)?.classList.contains('terminal-input')) return;
  const text = event.clipboardData ? event.clipboardData.getData('text') : '';
  if (!text) return;
  event.preventDefault();
  embeddedTerminal.view.paste(text);
});

let serverMonitor: any = null;
let hostKeyCompletion: any = null;

function mountServerMonitor() {
  if (serverMonitor || !window.SSHBossCore || !window.SSHBossCore.ServerMonitor) return;
  serverMonitor = new window.SSHBossCore.ServerMonitor({
    root: $('serverMonitorScreen'),
    transport: (window.SSHBossTransport || transportShim()) as CoreTypes.TransportClient,
    translate: t,
    connectSite: async (site, timeout) => {
      const result = await apiPost('/api/tabs/open', {
        name: site.name, site_name: site.name,
        session: {}, expected_site: { host: site.host, port: site.port, protocol: site.protocol }, connect_timeout: timeout,
      });
      if (result.success) {
        await refreshStatus();
        return result.tab.id;
      }
      if (result.challenge) {
        return new Promise(resolve => {
          showHostKeyChallenge(result.challenge);
          hostKeyCompletion = resolve;
        });
      }
      toast(errorMessage(result.error, t('Cannot connect.')), true);
      return null;
    },
    openTerminal: async tab => {
      const opened = await openTerminal(tab, true);
      if (!opened) serverMonitor.resume();
    },
    onClose: () => {
      closeModal('serverMonitorModal');
      $('serverMonitorToolbarBtn').focus();
    },
    onError: message => toast(errorMessage(message, t('The monitoring request failed.')), true),
    onNotice: (message, tone) => toast(message, tone === 'warn'),
    playAlert: playMonitorAlert,
  });
}

let monitorAudioContext: any = null;
function playMonitorAlert() {
  try {
    const AudioContextClass = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextClass) return;
    if (!monitorAudioContext) monitorAudioContext = new AudioContextClass();
    const context = monitorAudioContext;
    if (context.resume) void context.resume();
    const now = context.currentTime;
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    oscillator.connect(gain);
    gain.connect(context.destination);
    oscillator.type = 'sine';
    oscillator.frequency.value = 880;
    gain.gain.setValueAtTime(0, now);
    gain.gain.linearRampToValueAtTime(0.18, now + 0.02);
    gain.gain.linearRampToValueAtTime(0, now + 0.28);
    oscillator.start(now);
    oscillator.stop(now + 0.3);
  } catch (error: any) {
    // An audible alert is best-effort; never break monitoring over audio.
  }
}

function openServerMonitor() {
  mountServerMonitor();
  if (!serverMonitor) { toast(t('Server monitoring is unavailable in this frontend build.'), true); return; }
  openModal('serverMonitorModal');
  void serverMonitor.open();
}

function closeServerMonitor() { if (serverMonitor) serverMonitor.close(); }

/* ------------------------------------------------------------------ *
 * Modal and keyboard plumbing                                        *
 * ------------------------------------------------------------------ */

// Android WebView can leave the layout viewport unchanged behind the IME.
// Follow the visible area so ordinary dialogs remain reachable above it.
function updateDialogViewport() {
  const viewport = window.visualViewport;
  if (!viewport || viewport.width <= 0 || viewport.height <= 0) return;
  const style = document.documentElement.style;
  style.setProperty('--dialog-viewport-left', viewport.offsetLeft + 'px');
  style.setProperty('--dialog-viewport-top', viewport.offsetTop + 'px');
  style.setProperty('--dialog-viewport-width', viewport.width + 'px');
  style.setProperty('--dialog-viewport-height', viewport.height + 'px');
}
if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', updateDialogViewport);
  window.visualViewport.addEventListener('scroll', updateDialogViewport);
  updateDialogViewport();
}

function openModal(id: any) {
  const el = $(id);
  if (!el) return;
  // A child dialog may occur earlier in the document than its parent.
  // Stack by opening order, not DOM order or fixed per-dialog priorities.
  const others = Array.from(document.querySelectorAll('.modal-overlay.open')).filter(node => node !== el);
  const top = others.reduce((n, node) => Math.max(n, Number((node as HTMLElement).style.zIndex) || 1000), 999);
  el.style.zIndex = String(top + 1);
  el.classList.add('open');
  if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '-1');
  if (!el.contains(document.activeElement) && typeof el.focus === 'function') {
    try { el.focus({ preventScroll: true }); } catch (_: any) { el.focus(); }
  }
}
function closeModal(id: string): void {
  $(id).classList.remove('open');
  if (id === 'sessionUrlModal' && $('pasteSessionUrlInput')) $('pasteSessionUrlInput').value = '';
}
const { openActionCenter, closeActionCenter } = Object.assign(window,
  window.SSHBossCore.createActionCenter({ doc: document, t, openModal, closeModal, closeMenus }));

async function openProjectWebsite() {
  const url = 'https://fairuniversal.com';
  const open = window.SSHBossCore && window.SSHBossCore.openExternalUri;
  if (!open || !await open(url)) toast(t('Could not open: {names}', {names: url}), true);
}

function showHelp() {
  // The build stamps its Alaska Standard Time version (YY-MM-DD-HH)
  // into the page; a page served without that stamp shows no version line
  // rather than inventing one.
  const stampLine = $('buildVersion');
  if (stampLine) {
    const stamp = window.SSHBossBuildVersion || '';
    stampLine.textContent = stamp ? `SSHBoss ${stamp}` : '';
  }
  openModal('helpModal');
}

function setLowerPanelCollapsed(collapsed: any) {
  const panel = $('lowerPanel') || document.querySelector('.lower-panel');
  if (!panel) return;
  panel.classList.toggle('collapsed', !!collapsed);
  if (collapsed && $('cliInput') && document.activeElement === $('cliInput')) {
    try { $('cliInput').blur(); } catch (_: any) {}
  }
  const btn = $('toggleLowerPanelBtn');
  if (btn) {
    btn.textContent = collapsed ? '▴' : '▾';
    btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  }
  try { localStorage.setItem('sshboss-dock-collapsed', collapsed ? '1' : '0'); }
  catch (error: any) { /* session-only */ }
}

function toggleLowerPanel() {
  const panel = $('lowerPanel') || document.querySelector('.lower-panel');
  if (!panel) return;
  setLowerPanelCollapsed(!panel.classList.contains('collapsed'));
}

function toggleLowerPanelTall() {
  const panel = $('lowerPanel') || document.querySelector('.lower-panel');
  if (!panel) return;
  if (panel.classList.contains('collapsed')) {
    setLowerPanelCollapsed(false);
  }
  const nextTall = !panel.classList.contains('tall');
  panel.classList.toggle('tall', nextTall);
  const btn = $('expandLowerPanelBtn');
  if (btn) btn.classList.toggle('active', nextTall);
  try { localStorage.setItem('sshboss-dock-tall', nextTall ? '1' : '0'); }
  catch (error: any) { /* session-only */ }
}

try {
  if (localStorage.getItem('sshboss-dock-tall') === '1') {
    const panel = $('lowerPanel') || document.querySelector('.lower-panel');
    if (panel) panel.classList.add('tall');
    if ($('expandLowerPanelBtn')) $('expandLowerPanelBtn').classList.add('active');
  }
  if (localStorage.getItem('sshboss-dock-collapsed') === '1') {
    setLowerPanelCollapsed(true);
  }
} catch (error: any) { /* ignore storage errors */ }

let activeDockTab = 'queue';

function dockTabClick(name: any) {
  const panel = $('lowerPanel') || document.querySelector('.lower-panel');
  if (panel && !panel.classList.contains('collapsed') && activeDockTab === name) {
    setLowerPanelCollapsed(true);
    return;
  }
  switchTab(name);
}

function switchTab(name: any) {
  activeDockTab = name;
  closeLogContextMenu();
  const panel = $('lowerPanel') || document.querySelector('.lower-panel');
  if (panel && panel.classList.contains('collapsed')) {
    setLowerPanelCollapsed(false);
  }
  for (const key of ['queue', 'log', 'cli']) {
    $('tab' + key.charAt(0).toUpperCase() + key.slice(1)).style.display = key === name ? 'block' : 'none';
    $('tab' + key.charAt(0).toUpperCase() + key.slice(1) + 'Btn').classList.toggle('active', key === name);
  }
  if ($('queueControlsGroup')) $('queueControlsGroup').hidden = name !== 'queue';
  if ($('logControlsGroup')) $('logControlsGroup').hidden = name !== 'log';
  if ($('cliControlsGroup')) $('cliControlsGroup').hidden = name !== 'cli';
  if (name === 'cli') {
    $('tabCli').style.display = 'flex';
    focusCliInput();
  } else if ($('cliInput') && document.activeElement === $('cliInput')) {
    try { $('cliInput').blur(); } catch (_: any) {}
  }
  if (name === 'log') { markLogsRead(); refreshLogs(); }
  if (name === 'queue') refreshQueue();
}

function isTerminalCapturingKeys() {
  return Boolean(
    (document.body && document.body.classList.contains('terminal-only')) ||
    terminalWindowId() ||
    embeddedTerminal ||
    ($('terminalModal') && $('terminalModal').classList.contains('open')) ||
    ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open'))
  );
}

document.addEventListener('keydown', async (event) => {
  if (event.defaultPrevented) return;
  // Detached desktop terminal windows share index.html; never fire Commander shortcuts there.
  if ((document.body && document.body.classList.contains('terminal-only')) || terminalWindowId()) return;
  // Focused KDrive canvas owns keyboard shortcuts, including Escape.
  if (event.target && (event.target as any)?.closest && (event.target as any)?.closest('#x2goSurface, #rdpSurface')) return;
  /* CodeMirror edits in a contenteditable div, not a textarea, so the
   * tag test alone is not enough: focus inside the editor counts as a
   * field too, or the pane shortcuts (Ctrl+A, arrows, Backspace, F2, ...)
   * would fire while typing. */
  const inField = /^(INPUT|TEXTAREA|SELECT)$/.test((event.target as any)?.tagName) ||
    (event.target as any)?.isContentEditable === true ||
    ((event.target as any)?.closest && !!(event.target as any)?.closest('.cm-editor'));
  if (event.key === 'Escape') {
    if ($('actionCenterModal').classList.contains('open')) { event.preventDefault(); closeActionCenter(); return; }
    if ($('editorEncodingRetryModal').classList.contains('open')) { cancelEditorEncodingRetry(); return; }
    if ($('hostKeyModal').classList.contains('open')) { await cancelHostKey(); return; }
    if ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open')) { closeTerminalHelp(); return; }
    if ($('terminalModal').classList.contains('open')) { if (!embeddedTerminal) closeTerminal(); return; }
    if ($('moshSetupModal') && $('moshSetupModal').classList.contains('open')) { closeModal('moshSetupModal'); return; }
    if ($('serverMonitorModal').classList.contains('open')) { closeServerMonitor(); return; }
    if ($('x2goViewerModal').classList.contains('open')) { closeX2GoViewer(); return; }
    if ($('rdpViewerModal').classList.contains('open')) { closeBuiltinRdp(); return; }
    if (event.target && (event.target as any)?.closest && (event.target as any)?.closest('#terminalModal')) {
      return;
    }
    closeMenus();
    if ($('editorModal') && $('editorModal').classList.contains('open')) {
      // While focus is in the editor, CodeMirror owns Escape: it closes
      // its search panel first. Let that happen instead of closing the
      // whole editor from under it.
      const insideEditor = event.target && (event.target as any)?.closest &&
        !!(event.target as any)?.closest('#editorHost');
      if (insideEditor && $('editorHost').querySelector('.cm-panels')) return;
      closeEditor();
    }
    if ($('hostKeyModal') && $('hostKeyModal').classList.contains('open')) {
      await cancelHostKey();
    }
    if ($('terminalModal') && $('terminalModal').classList.contains('open') && !embeddedTerminal) {
      closeTerminal();
    }
    if ($('vaultPasswordChangeModal').classList.contains('open')) closeVaultPasswordChange();
    if ($('fullBackupModal').classList.contains('open')) closeFullBackup();
    document.querySelectorAll('.modal-overlay.open').forEach(node => {
      if (node.id === 'editorModal' || node.id === 'hostKeyModal' || node.id === 'terminalModal' || node.id === 'terminalHelpModal' || node.id === 'serverMonitorModal') return;
      node.classList.remove('open');
    });
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 's' && $('editorModal').classList.contains('open')) {
    event.preventDefault();
    await saveEditorFile();
    return;
  }
  /* Everything below is a page shortcut, so it is skipped while a field
   * holds the keyboard: Ctrl+N, Ctrl+L and Ctrl+R are readline keys (next
   * history, clear screen, reverse search), and acting on them here while
   * the terminal modal is open took them from a shell that was waiting for
   * them. */
  if (inField || isTerminalCapturingKeys()) return;
  if (serverMonitor && serverMonitor.isOpen && !$('terminalModal').classList.contains('open') &&
      !$('hostKeyModal').classList.contains('open') && !$('editorModal').classList.contains('open') &&
      serverMonitor.handleKey(event)) return;
  if (($('vaultGate') && $('vaultGate').style.display === 'flex') ||
      (event.target && (event.target as any)?.closest && (event.target as any)?.closest('.modal-overlay.open, #tabCli, #cliControlsGroup'))) {
    return;
  }
  if (event.ctrlKey && event.shiftKey && !event.altKey && !event.metaKey && event.key.toLowerCase() === 'p' && !document.querySelector('.modal-overlay.open')) {
    event.preventDefault();
    openActionCenter();
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 'n') {
    event.preventDefault();
    openSiteManager();
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 'l') {
    event.preventDefault();
    focusPane('local');
    $('localPathInput').focus();
    $('localPathInput').select();
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 'r') {
    event.preventDefault();
    focusPane('remote');
    $('remotePathInput').focus();
    $('remotePathInput').select();
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 'a') {
    event.preventDefault();
    selectAllInFocusedPane();
    return;
  }
  if (event.ctrlKey && !event.altKey && !event.metaKey && event.key.toLowerCase() === 'h') {
    event.preventDefault();
    toggleHiddenFiles();
    return;
  }
  // Repeated letters cycle through the currently visible, sorted entries.
  // Do not steal text from controls, dialogs, IME input or modified shortcuts.
  const paneTarget = event.target === document || event.target === document.body ||
    (event.target && (event.target as any)?.closest && (event.target as any)?.closest('#localPane, #remotePane'));
  if (paneTarget && !document.querySelector('.modal-overlay.open') &&
      !event.ctrlKey && !event.altKey && !event.metaKey && !event.isComposing &&
      Array.from(event.key).length === 1 && /^\p{L}$/u.test(event.key)) {
    const pane = state[state.focusPane];
    const visible = visiblePaneEntries(state.focusPane);
    if (pane && pane.selection.size && visible.length) {
      const selected = pane.lastClicked && pane.selection.has(pane.lastClicked)
        ? pane.lastClicked : selectedNames(state.focusPane)[0];
      const current = visible.findIndex((entry: any) => entry.name === selected);
      const letter = event.key.toLocaleLowerCase(languageTag);
      for (let step = 1; step <= visible.length; step++) {
        const entry = visible[(current + step + visible.length) % visible.length];
        if (String(entry.name || '').toLocaleLowerCase(languageTag).startsWith(letter)) {
          event.preventDefault();
          selectEntry(state.focusPane, entry);
          const row = (Array.from($(state.focusPane + 'FileList').children) as HTMLElement[])
            .find((item: any) => item.dataset.name === entry.name);
          if (row && typeof (row as HTMLElement).scrollIntoView === 'function') (row as HTMLElement).scrollIntoView({ block: 'nearest' });
          return;
        }
      }
    }
  }
  switch (event.key) {
    case 'F1': event.preventDefault(); showHelp(); break;
    case 'F2': event.preventDefault(); if (event.shiftKey) compareDirectories(); else renamePrompt(state.focusPane); break;
    case '+': if (!event.ctrlKey && !event.altKey && !event.metaKey) { event.preventDefault(); selectByMaskPrompt(true); } break;
    case '-': if (!event.ctrlKey && !event.altKey && !event.metaKey) { event.preventDefault(); selectByMaskPrompt(false); } break;
    case 'F3': event.preventDefault(); viewSelected(); break;
    case 'F4':
      event.preventDefault();
      if (event.shiftKey) { void newFilePrompt(state.focusPane); }
      else { void editSelected(); }
      break;
    case 'F5': event.preventDefault(); copyToOtherPane(); break;
    case 'F6': event.preventDefault(); moveToOtherPane(); break;
    case 'F7': event.preventDefault(); newFolderPrompt(state.focusPane); break;
    case 'F8': event.preventDefault(); deletePrompt(state.focusPane); break;
    case 'F9': event.preventDefault(); permissionsPrompt(state.focusPane); break;
    case 'F10': event.preventDefault(); disconnectActiveTab(); break;
    case 'Enter': {
      const names = selectedNames(state.focusPane);
      if (names.length === 1) {
        const entry = visiblePaneEntries(state.focusPane).find((item: any) => item.name === names[0]);
        if (entry) openEntry(state.focusPane, entry);
      }
      break;
    }
    case 'Backspace': event.preventDefault(); goUp(state.focusPane); break;
    case 'ArrowDown':
    case 'ArrowUp':
    case 'Home':
    case 'End': {
      const pane = state[state.focusPane];
      const visible = visiblePaneEntries(state.focusPane);
      if (!pane || !visible.length) break;
      event.preventDefault();
      const names = visible.map((item: any) => item.name);
      let idx = pane.lastClicked ? names.indexOf(pane.lastClicked) : -1;
      if (event.key === 'Home') idx = 0;
      else if (event.key === 'End') idx = names.length - 1;
      else if (event.key === 'ArrowDown') idx = Math.min(names.length - 1, idx + 1);
      else if (event.key === 'ArrowUp') idx = Math.max(0, idx <= 0 ? 0 : idx - 1);
      const target = visible[idx];
      if (target) selectEntry(state.focusPane, target, event);
      break;
    }
  }
});

/* ------------------------------------------------------------------ *
 * Custom commands (Explorer-style persisted command templates)       *
 * ------------------------------------------------------------------ */

const {
  openCustomCommands, saveCustomCommand, deleteCustomCommand,
  runCustomCommand, insertCustomCommandToken,
} = Object.assign(window, window.SSHBossCore.createCustomCommandsController({
  $, t, tn, sideLabel, state, selectedNames, tabId,
  openModal, toast, errorMessage, refreshPanes, apiPost,
}));

// --- Remote desktop (RDP/X2Go), vault password, and full backup ---
const {
  openRemoteDesktop, checkRemoteDesktop, installRemoteDesktop,
  launchRemoteDesktop, loadRemoteDesktopScriptForEdit,
  saveCustomRemoteDesktopScript, resetCustomRemoteDesktopScript,
  copyRemoteDesktopScript, connectBuiltinRdp, closeBuiltinRdp,
  showRdpKeyboard, toggleRdpRightClickMode, toggleRdpScrollMode,
  isAndroidDesktopTunnelKeepaliveRunning,
  refreshX2GoSessions, closeX2GoViewer, suspendX2GoViewer,
  fitX2GoViewer, sendX2GoClipboard, terminateSelectedX2GoSession,
} = Object.assign(window, window.SSHBossCore.createRemoteDesktopController({
  $, t, state, hostCaps, setScriptEditorValue, getScriptEditorValue,
  normalizeScriptText, utf8ToBase64, openTerminal, openModal, closeModal,
  toast, errorMessage, apiGet, apiPost,
}));

const {
  openFullBackup, closeFullBackup, exportFullBackup, reviewFullBackup,
  importFullBackup, setBackupSessionSelection, setBackupKeySelection,
  openVaultPasswordChange, closeVaultPasswordChange, changeVaultPassword,
  openVaultStageRecovery, inspectVaultStages,
} = Object.assign(window, window.SSHBossCore.createVaultAndBackupController({
  $, t, state, openModal, closeModal, apiGet, apiPost, requireLocalVaultUnlock,
  loadTransferSettings: () => window.loadTransferSettings(), loadSessions,
  loadWorkspaces: () => window.loadWorkspaces(),
  loadCustomCommands: () => window.loadCustomCommands(),
  refreshStatus, loadLocal, loadRemote, refreshQueue,
  refreshImportedSite, refreshSshKeyVaultPicker,
}));

/* ------------------------------------------------------------------ *
 * Transfer settings, preferences, properties, and shell uploads      *
 * ------------------------------------------------------------------ */

let preferences: any = null;
let transferSettings: Record<string, any> = Object.assign({}, window.SSHBossCore.TRANSFER_DEFAULTS);

const {
  loadTransferSettings, openTransferSettings, saveTransferSettings,
  resetTransferSettings, transferOptions,
  saveCurrentTransferPreset, deleteSelectedTransferPreset,
  fillPresetRulesFromActiveTab,
  openPreferences, savePreferences, resetPreferences, switchPrefTab,
  savePrefInstallScript, resetPrefInstallScript,
  openCleanup, toggleCleanupAll, runCleanup,
  openXmlLogViewer, refreshXmlLogViewer, clearXmlLogFile,
} = Object.assign(window, window.SSHBossCore.createTransferAndPreferencesController({
  $, t, state, tabId, activeTab, selectedNames, openModal, closeModal,
  toast, errorMessage, formatBytes, switchTab, refreshQueue,
  getScriptEditorValue, setScriptEditorValue, normalizeScriptText,
  apiGet, apiPost,
  readSettings: () => transferSettings as any,
  readPreferences: () => preferences,
  onSettingsChanged: (nextSettings, nextPrefs) => {
    transferSettings = nextSettings;
    preferences = nextPrefs;
  },
}));

const {
  propertyTable, applyExplorerMode, toggleExplorerMode, checkShellPending,
  shellUploadConfirm, shellUploadDismiss,
  openProperties, viewSelected, editSelected, promptDuplicate,
  promptLink, promptRemoteCopy, promptCopyId,
  openRemoteTransfer, runRemoteTransfer,
} = Object.assign(window, window.SSHBossCore.createPropertiesAndRemoteOpsController({
  $, t, tn, getLanguageTag: () => languageTag, sideLabel, state, tabId, activeTab,
  selectedNames, hostCaps, safGap, isSymlinkEntry, isBrokenEntry,
  formatBytes, formatEntryDate, openModal, closeModal,
  toast, errorMessage, addClientLog, switchTab, refreshQueue,
  refreshPanes, apiGet, apiPost,
}));

const {
  openS3Versions, refreshS3Versions,
  openDavTools, getDavEtag, setDavEtagPrecondition, clearDavEtagPrecondition,
  getDavProperty, saveDavProperty, removeDavProperty,
  lockDavResource, unlockDavResource, loadDavLockToken,
} = Object.assign(window, window.SSHBossCore.createS3DavToolsController({
  $, t, state,
  getPreferences: () => preferences,
  activeTab, selectedNames, openModal, toast, errorMessage,
  formatBytes, apiPost, refreshQueue, loadRemote,
}));

const {
  openChecksum,
} = Object.assign(window, window.SSHBossCore.createChecksumToolsController({
  $, t, sideLabel, state, activeTab, selectedNames,
  openModal, toast, errorMessage, propertyTable,
  refreshPanes, apiPost,
}));

/* ------------------------------------------------------------------ *
 * Startup polling                                                    *
 * ------------------------------------------------------------------ */

async function lockLocalVault() {
  if (!window.confirm(t('Lock the local credential vault and disconnect open sessions?'))) return;
  const result = await apiPost('/api/vault/lock', {});
  if (result && result.success) window.location.reload();
  else toast(result && result.error ? t(result.error) : t('Could not lock the local vault.'), true);
}

async function retryVaultConfigurationLock() {
  const retryBtn = $('vaultRetryButton');
  if (retryBtn) retryBtn.disabled = true;
  $('vaultGateError').textContent = '';
  const retried = await apiPost('/api/vault/retry-lock', {});
  if (!retried || !retried.success) {
    $('vaultGateError').textContent = retried && retried.error ? t(retried.error) : t('Could not unlock the local vault.');
    if (retryBtn) retryBtn.disabled = false;
    return false;
  }
  if (await requireLocalVaultUnlock()) {
    await completeCommanderBoot();
    return true;
  }
  return false;
}

async function requireLocalVaultUnlock() {
  const status = await apiGet('/api/vault/status');
  const bioButton = $('vaultBiometricButton');
  const bioDisable = $('vaultBiometricDisable');
  const bioRow = $('vaultBiometricEnrollRow');
  const bioHint = $('vaultBiometricHint');
  bioButton.style.display = bioDisable.style.display = bioRow.style.display = bioHint.style.display = 'none';
  $('vaultBiometricEnroll').checked = false;
  if (!status || !status.success) {
    $('vaultGate').style.display = 'flex';
    $('vaultGateTitle').textContent = t('Unlock SSHBoss vault');
    $('vaultGateDescription').textContent = '';
    if ($('vaultPasswordFields')) $('vaultPasswordFields').style.display = 'none';
    $('vaultGateError').textContent = status && status.error ? t(status.error) : t('Could not unlock the local vault.');
    $('vaultUnlockButton').disabled = true;
    $('vaultUnlockButton').style.display = 'none';
    if ($('vaultRetryButton')) {
      $('vaultRetryButton').textContent = t('Retry');
      $('vaultRetryButton').disabled = false;
      $('vaultRetryButton').style.display = '';
    }
    return false;
  }
  if ($('vaultPasswordFields')) $('vaultPasswordFields').style.display = '';
  if ($('vaultRetryButton')) $('vaultRetryButton').style.display = 'none';
  $('vaultUnlockButton').style.display = '';
  $('vaultUnlockButton').disabled = false;
  const vaultState = status.vault;
  if (vaultState === 'unlocked') {
    $('vaultGate').style.display = 'none';
    return true;
  }
  const gate = $('vaultGate');
  const setup = vaultState === 'setup_required';
  $('vaultGateTitle').textContent = setup ? t('Set up your local credential vault') : t('Unlock SSHBoss vault');
  $('vaultGateDescription').textContent = setup
    ? t('Choose a separate vault password. It will be required each time SSHBoss starts.')
    : t('Enter your separate vault password to unlock saved credentials on this device.');
  $('vaultConfirmRow').style.display = setup ? '' : 'none';
  $('vaultUnlockButton').textContent = setup ? t('Create vault') : t('Unlock vault');
  $('vaultPassword').autocomplete = setup ? 'new-password' : 'current-password';
  const caps = hostCaps();
  let biometric = null;
  if (caps && SSHBossCore.isAndroidHost(caps) && caps.biometrics &&
      window.SSHBossCore && typeof window.SSHBossCore.readBiometricStatus === 'function') {
    try { biometric = await window.SSHBossCore.readBiometricStatus(); } catch (_: any) { /* Password remains available. */ }
  }
  $('vaultBiometricEnrollLabel').textContent = t('Enable biometric unlock on this device');
  bioHint.textContent = t('Your vault password remains required if biometrics are unavailable or changed.');
  bioButton.textContent = t('Unlock with biometrics');
  bioDisable.textContent = t('Disable biometric unlock');
  if (biometric) {
    bioRow.style.display = biometric.available && !biometric.enabled ? '' : 'none';
    bioHint.style.display = biometric.available || biometric.enabled ? '' : 'none';
    bioButton.style.display = !setup && biometric.available && biometric.enabled ? '' : 'none';
    bioDisable.style.display = biometric.enabled ? '' : 'none';
  }
  gate.style.display = 'flex';
  $('vaultPassword').focus();
  return new Promise(resolve => {
    function setBusy(busy: boolean) {
      $('vaultUnlockButton').disabled = busy;
      bioButton.disabled = busy;
      bioDisable.disabled = busy;
    }
    const bindBiometricButtons = window.SSHBossCore && window.SSHBossCore.bindBiometricGateButtons;
    if (biometric && typeof bindBiometricButtons === 'function') {
      bindBiometricButtons(
        { unlock: bioButton, disable: bioDisable },
        {
          setBusy,
          clearError: () => { $('vaultGateError').textContent = ''; },
          unlocked: () => {
            $('vaultPassword').value = '';
            gate.style.display = 'none';
            resolve(true);
          },
          unlockFailed: () => {
            $('vaultGateError').textContent = t('Biometric unlock failed or was cancelled. Use your vault password.');
          },
          disabled: () => {
            biometric.enabled = false;
            bioButton.style.display = bioDisable.style.display = 'none';
            bioRow.style.display = biometric.available ? '' : 'none';
          },
          disableFailed: () => {
            $('vaultGateError').textContent = t('Could not disable biometric unlock.');
          },
        },
      );
    }
    const vaultGateForm = $('vaultGateForm');
    if (vaultGateSubmitHandler) {
      vaultGateForm.removeEventListener('submit', vaultGateSubmitHandler);
    }
    vaultGateSubmitHandler = async (event: any) => {
      event.preventDefault();
      const password = $('vaultPassword').value;
      if (setup && password !== $('vaultPasswordConfirm').value) {
        $('vaultGateError').textContent = t('The passwords do not match.');
        return;
      }
      setBusy(true);
      $('vaultGateError').textContent = '';
      const result = await apiPost('/api/vault/unlock', { password });
      if (!result || !result.success) {
        setBusy(false);
        $('vaultGateError').textContent = result && result.error ? t(result.error) : t('Could not unlock the local vault.');
        $('vaultPassword').select();
        return;
      }
      if (biometric && biometric.available && !biometric.enabled && $('vaultBiometricEnroll').checked) {
        try { await window.SSHBossCore.enrollBiometrics(password); }
        catch (_: any) { toast(t('Biometric setup failed or was cancelled. You can continue using your vault password.'), true); }
      }
      setBusy(false);
      $('vaultPassword').value = '';
      $('vaultPasswordConfirm').value = '';
      gate.style.display = 'none';
      resolve(true);
    };
    vaultGateForm.addEventListener('submit', vaultGateSubmitHandler);
  });
}

/* A window opened for one terminal must not boot the whole commander: this
 * document has no file panes, no queue and no vault gate to answer, and
 * starting them would run a second copy of every timer against the same
 * service. The window's own label names the terminal it is for. */
function terminalWindowId() {
  const fromCore = window.SSHBossCore && window.SSHBossCore.terminalWindowLabel
    ? window.SSHBossCore.terminalWindowLabel() : null;
  const injected = window.__SSHBOSS_TERMINAL_LABEL__;
  for (const label of [fromCore, injected]) {
    if (typeof label === 'string' && /^terminal-[A-Za-z0-9_-]+$/.test(label)) {
      return label.slice('terminal-'.length);
    }
  }
  // A host with neither window metadata nor a label (a test harness, or an
  // embedder that mounts one terminal per document) can name it in the URL.
  const parameter = new URLSearchParams(window.location.search).get('terminal');
  return parameter && /^[A-Za-z0-9_-]+$/.test(parameter) ? parameter : null;
}

function bootTerminalWindow(terminal: any) {
  // The terminal window is the terminal: no commander behind it.
  document.body.classList.add('terminal-only');
  const host = $('terminalScreen');
  if (!host) return;
  /* The transfer line. A terminal window is its own document, so it cannot
   * borrow the commander's queue poll: it reads the same route and shows the
   * result in a strip beside the canvas. The line is never painted into the
   * grid - text in the emulated screen would overwrite what the shell owns. */
  const transferLine = document.createElement('div');
  transferLine.className = 'terminal-transfer-line';
  transferLine.setAttribute('role', 'status');
  transferLine.setAttribute('aria-live', 'polite');
  transferLine.style.display = 'none';
  document.body.appendChild(transferLine);
  const screen = document.createElement('div');
  screen.id = 'terminalWindowScreen';
  screen.className = 'terminal-window-screen';
  // The modal and all other body children are hidden in terminal-only mode;
  // placing the canvas inside the modal would hide it with its ancestor.
  document.body.appendChild(screen);
  const toolbar = document.createElement('div');
  toolbar.className = 'terminal-window-toolbar';
  const smaller = document.createElement('button');
  smaller.type = 'button'; smaller.className = 'btn'; smaller.textContent = '−';
  smaller.title = t('Decrease terminal text size'); smaller.setAttribute('aria-label', smaller.title);
  const larger = document.createElement('button');
  larger.type = 'button'; larger.className = 'btn'; larger.textContent = '+';
  larger.title = t('Increase terminal text size'); larger.setAttribute('aria-label', larger.title);
  const all = document.createElement('button');
  all.type = 'button'; all.className = 'btn'; all.textContent = t('Copy All Text');
  const help = document.createElement('button');
  help.type = 'button'; help.className = 'btn'; help.textContent = t('Help');
  const status = document.createElement('span');
  status.className = 'terminal-copy-status'; status.setAttribute('role', 'status');
  toolbar.append(smaller, larger, all, help, status);
  document.body.appendChild(toolbar);
  document.querySelectorAll('.modal-overlay').forEach(node => node.classList.add('modal-closed'));
  const view = window.SSHBossCore.terminalWindow({
    container: screen,
    statusElement: transferLine,
    fontSize: readTerminalFontSize(),
    terminal,
    transport: (window.SSHBossTransport || transportShim()) as CoreTypes.TransportClient,
    onClipboardError: () => { status.textContent = t('Cannot access the clipboard.'); },
    onTitle: title => {
      if (title && title.trim()) document.title = title;
    },
    onEnded: reason => {
      const banner = document.createElement('div');
      banner.className = 'terminal-window-ended';
      banner.textContent = reason
        ? errorMessage(reason, t('The terminal session ended.'))
        : t('The terminal session ended.');
      screen.parentNode?.insertBefore(banner, screen);
    }
  });
  const copyText = async (selection: any) => {
    try {
      const text = selection ? await view.copySelection() : await view.copyAllText();
      status.textContent = text ? t('Copied to the clipboard.') : t(selection ? 'There is nothing selected.' : 'There is no terminal text to copy.');
    } catch (_: any) { status.textContent = t('Cannot copy terminal text to the clipboard.'); }
  };
  smaller.addEventListener('click', () => { saveTerminalFontSize(view.changeTextSize(-1)); smaller.blur(); if (typeof view.focus === 'function') view.focus(); });
  larger.addEventListener('click', () => { saveTerminalFontSize(view.changeTextSize(1)); larger.blur(); if (typeof view.focus === 'function') view.focus(); });
  all.addEventListener('click', () => { all.blur(); if (typeof view.focus === 'function') view.focus(); void copyText(false); });
  help.addEventListener('click', () => { help.blur(); showTerminalCopyHelp(); });
  document.addEventListener('keydown', event => {
    if (event.defaultPrevented) return;
    if ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open')) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeTerminalHelp();
      }
      return;
    }
    if (event.target && (event.target as any)?.closest && (event.target as any)?.closest('.terminal-window-toolbar') &&
        ['Enter', ' ', 'Tab'].includes(event.key)) return;
    const key = typeof event.key === 'string' ? event.key.toLowerCase() : '';
    /* The selection a mouse drag made lives in the terminal model, not in
     * the document, so the browser's own copy never sees it. Ctrl+Shift+C
     * copies it explicitly, and a plain Ctrl+C copies it while it is open -
     * which is what the browser does with a DOM selection below, and what
     * every terminal that selects with a mouse does. With nothing selected,
     * Ctrl+C stays the shell's interrupt. */
    if (event.ctrlKey && !event.metaKey && !event.altKey && key === 'c' && (event.shiftKey || view.selection)) {
      event.preventDefault();
      void copyText(true);
      return;
    }
    if (event.ctrlKey && key === 'c' && String(window.getSelection())) return;
    view.handleKey(event);
  });
  document.addEventListener('paste', event => {
    if (event.defaultPrevented || ($('terminalHelpModal') && $('terminalHelpModal').classList.contains('open'))) return;
    const text = event.clipboardData ? event.clipboardData.getData('text') : '';
    if (!text) return;
    event.preventDefault();
    view.paste(text);
  });
  /* Closing the window closes its shell. \`close\` tells the backend, which
   * is what actually ends the remote PTY; the native side also closes it
   * when the window is destroyed, because a window being torn down does not
   * reliably run this. Doing both is harmless - closing twice is answered
   * the same - and it means a shell cannot outlive the window that showed
   * it either way. */
  window.addEventListener('beforeunload', () => { void view.close(); });
  if (typeof window.SSHBossCore.transferStatusLine === 'function' &&
      typeof view.setTransferStatus === 'function') {
    const showTransferLine = (rows: any) => {
      const line = window.SSHBossCore.transferStatusLine(rows);
      view.setTransferStatus(line);
      document.body.classList.toggle('terminal-transfer-visible', !!line);
    };
    const pollTransfers = async () => {
      const data = await apiGet('/api/transfers');
      if (!data) return;
      showTransferLine(Array.isArray(data.transfers) ? data.transfers : []);
    };
    const transferTimer = setInterval(pollTransfers, 1000);
    window.addEventListener('beforeunload', () => clearInterval(transferTimer));
    void pollTransfers();
  }
  view.start();
}

let autoReconnectRequests = 0;
async function pollAutoReconnect() {
  // The service reserves each saved session; bounded concurrency lets a
  // slow host avoid delaying every other site's retry.
  if (autoReconnectRequests >= 4) return;
  autoReconnectRequests++;
  try {
    const response = await apiPost('/api/auto-reconnect/tick', {});
    if (!response.success) {
      toast(errorMessage(response.error, t('Auto reconnect could not be checked.')), true);
      return;
    }
    if (!response.attempted) return;
    await refreshLogs();
    const result = response.result || {};
    if (result.warning) toast(result.warning, true);
    if (result.challenge) {
      result.challenge.name = response.attempted;
      automaticChallenges.push(result.challenge);
      showNextAutomaticChallenge();
    } else if (result.success) {
      await refreshStatus();
      if (result.tab && result.tab.id === state.activeTab) {
        if (['rdp', 'x2go'].includes(((result.tab.session && result.tab.session.protocol) || result.tab.protocol || '').toLowerCase())) openRemoteDesktop(result.tab.id);
        else await loadRemote(state.remote.path);
      }
    } else {
      toast(errorMessage(result.error, t('Automatic reconnection failed for {name}.', {name: response.attempted})), true);
    }
  } finally { autoReconnectRequests--; }
}

let commanderBootCompleted = false;
async function completeCommanderBoot() {
  if (commanderBootCompleted) return;
  commanderBootCompleted = true;
  await loadTransferSettings();
  await refreshStatus();
  await loadLocal(state.local.path || '');
  initLocalRootSwitcher();
  await loadRemote(state.remote.path);
  refreshQueue();
  await restoreOpenInPageTerminal();
  checkShellPending();
  void checkNativeLaunchUrl();
  setInterval(checkNativeLaunchUrl, 1000);
  setInterval(checkShellPending, 15000);
  setInterval(refreshQueue, 2000);
  setInterval(refreshLogs, 4000);
  setInterval(refreshStatus, 15000);
  void pollAutoReconnect();
  setInterval(pollAutoReconnect, 1000);
  /* A session can end while this window is not the one being looked at: on a
   * desktop the shell that says so runs in its own window, and a server that
   * was told to shut down takes the tab's connection with it. The status is
   * asked again when this window is looked at again rather than only every
   * fifteen seconds, so the badge has caught up by the time the panes are
   * being used. */
  window.addEventListener('focus', () => {
    void refreshStatus();
    void restoreOpenInPageTerminal();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      void refreshStatus();
      void restoreOpenInPageTerminal();
    }
  });
}

async function boot() {
  const terminalOnly = terminalWindowId();
  if (terminalOnly) { bootTerminalWindow(terminalOnly); return; }
  bindModalCloseActions();
  bindMenuToggleActions();
  bindMenuItemActions();
  bindCommanderPaneSortEvents();
  bindCommanderEnterActions();
  bindCommanderShellActions();
  bindCommonDialogActions();
  bindConnectionSecurityDialogActions();
  bindRemoteDesktopAndTerminalActions();
  bindTransferBackupAndProtocolDialogActions();
  bindEditingAndSearchDialogActions();
  bindRemoteDesktopSelectionInputs();
  bindRemoteDesktopChangeActions();
  bindSiteTunnelCredentialInputs();
  bindSharedInputActions();
  bindSharedChangeActions();
  bindCliInputEvents();
  await loadHostCapabilities();
  applyExplorerMode();
  updateHiddenFilesMenuLabel();
  populateMobileFileActions();
  mountShell();
  bindCommanderPaneEvents();
  const caps = hostCaps();
  if ($('androidShareMenuItem')) $('androidShareMenuItem').hidden = !(caps && SSHBossCore.isAndroidHost(caps) && caps.nativeIpc && caps.shareIntents && (window.SSHBossCore && window.SSHBossCore.nativeInvoker(window)));
  for (const id of ['vaultChangeButton', 'vaultChangeMenuItem']) {
    if ($(id)) $(id).hidden = SSHBossCore.isAndroidHost(caps);
  }
  mountServerMonitor();
  /* The agent hint is static per host: say once why agent login is not
   * offered instead of failing the connection later. */
  updateAgentHint(sshAgentGap());
  /* The Kerberos hint is static per host: say once why the settings
   * cannot work here instead of failing the connection later. */
  updateGssapiHint();
  listenForNativeDrops();
  if (!await requireLocalVaultUnlock()) return;
  await completeCommanderBoot();
}


Object.assign(win, {
  normalizeLanguage,
  t,
  tn,
  translateReason,
  sideLabel,
  fillLanguageSelect,
  localizeStaticPage,
  changeLanguage,
  $,
  applyTheme,
  toggleTheme,
  readUiScale,
  applyUiScale,
  cycleUiScale,
  closeMenus,
  toggleMenu,
  menuAction,
  api,
  apiGet,
  apiPost,
  errorMessage,
  toast,
  formatBytes,
  escapeHtml,
  encodePath,
  encodeSafSegment,
  isSymlinkEntry,
  isBrokenEntry,
  formatEntryDate,
  joinPath,
  parentPath,
  safParentPath,
  safAtTreeRoot,
  isSafPath,
  localParentPath,
  activeTab,
  tabId,
  refreshStatus,
  canInstallVaultKey,
  updateVaultKeyInstallButton,
  updateRemoteDesktopButton,
  renderTabs,
  showHostKeyBar,
  pinHostKey,
  selectTab,
  closeTab,
  disconnectActiveTab,
  newTab,
  openNewLocalTabPrompt,
  showNextAutomaticChallenge,
  showHostKeyChallenge,
  acceptHostKey,
  cancelHostKey,
  reconnectTab,
  listingEntries,
  loadLocal,
  loadHostCapabilities,
  hostCaps,
  hostGap,
  sshAgentGap,
  updateAgentHint,
  gssapiGap,
  gssapiKexGap,
  updateGssapiHint,
  safGap,
  initLocalRootSwitcher,
  syncLocalRootSelect,
  transportShim,
  revealMobileSection,
  mountShell,
  populateMobileFileActions,
  loadRemote,
  entrySortTime,
  visiblePaneEntries,
  pruneInvisibleSelection,
  togglePaneSort,
  setPaneFilter,
  clearPaneFilter,
  updateHiddenFilesMenuLabel,
  toggleHiddenFiles,
  quickProtocolChanged,
  quickConnectSavedSite,
  quickConnectFromPane,
  renderRemoteEmptyHub,
  updateSortHeaders,
  renderPane,
  selectEntry,
  selectedNames,
  loadPane,
  navigateSync,
  openEntry,
  goUp,
  toggleSyncBrowse,
  beginDrag,
  endDrag,
  rowPointerDragStart,
  pointerPaneAt,
  highlightPointerPane,
  movePointerDragGhost,
  rowPointerDragMove,
  endPointerDragListeners,
  rowPointerDragEnd,
  rowPointerDragCancel,
  rowPointerDragKey,
  dragOverPane,
  dragLeavePane,
  collectDesktopDrop,
  readDroppedFile,
  queueDesktopFile,
  saveLocalDesktopFile,
  dropOnPane,
  applyDropApprovals,
  listenForNativeDrops,
  bindModalCloseActions,
  bindMenuToggleActions,
  bindMenuItemActions,
  bindCommanderPaneSortEvents,
  bindCommanderEnterActions,
  bindRemoteDesktopSelectionInputs,
  bindRemoteDesktopChangeActions,
  bindSiteTunnelCredentialInputs,
  bindSharedInputActions,
  bindSharedChangeActions,
  bindCommonDialogActions,
  bindConnectionSecurityDialogActions,
  bindEditingAndSearchDialogActions,
  bindTransferBackupAndProtocolDialogActions,
  bindRemoteDesktopAndTerminalActions,
  bindCommanderShellActions,
  bindCliInputEvents,
  bindCommanderPaneEvents,
  focusPane,
  selectAllInFocusedPane,
  clearFocusedSelection,
  invertFocusedSelection,
  selectByMaskPrompt,
  openCompareDirectoriesModal,
  applyCompareDirectoriesModal,
  compareDirectories,
  actionUpload,
  actionDownload,
  pollAndroidShareStatus,
  cancelAndroidShare,
  shareSelectedFiles,
  copyToOtherPane,
  moveToOtherPane,
  queueWithOverwriteDecision,
  transfer,
  newFilePrompt,
  newFolderPrompt,
  renamePrompt,
  permissionsPrompt,
  deletePrompt,
  refreshPanes,
  refreshAll,
  foregroundService,
  syncForegroundService,
  inspectRetainedUploads,
  updateQueueTabLabel,
  sameTransferDirectory,
  refreshTransferDestination,
  refreshCompletedTransfers,
  refreshQueue,
  renderPendingConflicts,
  decideConflict,
  cancelTask,
  retryTask,
  prioritizeTask,
  togglePause,
  clearFinished,
  cancelAllTasks,
  retryAllFailedTasks,
  logStamp,
  addClientLog,
  logTabActive,
  paintUnreadErrors,
  markLogsRead,
  logLine,
  logSelection,
  renderLogs,
  closeLogContextMenu,
  finishLogDrag,
  closePaneContextMenu,
  openPaneContextMenu,
  paneContextAction,
  paneContextOpen,
  paneContextTransfer,
  copyTextToClipboard,
  paneContextCopyPath,
  copyLogContext,
  refreshLogs,
  focusCliInput,
  handleCliSurfaceClick,
  clearCliConsole,
  execCliCommand,
  normalizeScriptText,
  utf8ToBase64,
  setScriptEditorValue,
  getScriptEditorValue,
  updateMoshScriptToolbarState,
  onMoshScriptInput,
  saveCustomMoshScript,
  resetCustomMoshScript,
  terminalTitleOf,
  presentMoshSetupModal,
  checkMoshServer,
  installMoshOnServer,
  copyMoshScript,
  fallbackMoshToSshTerminal,
  retryOpenMoshTerminal,
  openTerminal,
  terminalTouchExtras,
  terminalFontStorage,
  readTerminalFontSize,
  saveTerminalFontSize,
  openTerminalInPage,
  restoreOpenInPageTerminal,
  syncTerminalSelectionBar,
  blurTerminalControl,
  showTerminalCopyHelp,
  focusActiveTerminal,
  closeTerminalHelp,
  changeTerminalTextSize,
  copyTerminalText,
  copyTerminalAllText,
  copyTerminalSelection,
  clearTerminalSelection,
  sendTerminalBytes,
  closeTerminal,
  mountServerMonitor,
  playMonitorAlert,
  openServerMonitor,
  closeServerMonitor,
  updateDialogViewport,
  openModal,
  closeModal,
  openProjectWebsite,
  showHelp,
  setLowerPanelCollapsed,
  toggleLowerPanel,
  toggleLowerPanelTall,
  dockTabClick,
  switchTab,
  isTerminalCapturingKeys,
  lockLocalVault,
  retryVaultConfigurationLock,
  requireLocalVaultUnlock,
  terminalWindowId,
  bootTerminalWindow,
  pollAutoReconnect,
  completeCommanderBoot,
  boot,
});
Object.defineProperty(win, 'state', {
  configurable: true,
  enumerable: true,
  get: () => state,
});
Object.defineProperty(win, 'transferSettings', {
  configurable: true,
  enumerable: true,
  get: () => transferSettings,
  set: (value: any) => { transferSettings = value; },
});

boot();

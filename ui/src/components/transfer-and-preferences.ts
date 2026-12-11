/**
 * Transfer presets/settings, application preferences, XML action log viewer,
 * local data cleanup, and remote-to-remote copy/move controller.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

export interface TransferPreferencesDomElement {
  id?: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  open?: boolean;
  textContent: string | null;
  innerHTML: string;
  style: { display: string };
  dataset: Record<string, string | undefined>;
  options?: ArrayLike<{ value: string }>;
  classList: {
    toggle(name: string, force?: boolean): boolean;
    contains(name: string): boolean;
  };
  setAttribute(name: string, value: string): void;
  appendChild(child: Node): Node;
  querySelectorAll(selector: string): ArrayLike<TransferPreferencesDomElement>;
}

export interface TransferSettingsShape {
  preset: string;
  presetOverrides?: string[];
  transfer: string;
  filemask: string;
  speed: number;
  resumesupport: string;
  resumeSize: number;
  resume: boolean;
  preserveTime: boolean;
  newerOnly: boolean;
  append: boolean;
  noPermissions: boolean;
  priority: boolean;
  permissions?: string;
  preserveTimeDirs?: boolean;
}

export interface StoredPreferencesShape {
  preset?: string;
  preset_overrides?: string[];
  transfer?: string;
  filemask?: string;
  speed?: number;
  resumesupport?: string;
  resume?: boolean;
  preserve_time?: boolean;
  newer_only?: boolean;
  append?: boolean;
  no_permissions?: boolean;
  priority?: boolean;
  permissions?: string;
  preserve_time_dirs?: boolean;
  confirm_overwrite?: boolean;
  confirm_delete?: boolean;
  xml_log_enabled?: boolean;
  xml_log_path?: string;
  custom_install_scripts?: Record<string, string>;
  [key: string]: unknown;
}

export interface TransferPresetRecord {
  name?: string;
  description?: string;
  transfer?: string | null;
  filemask?: string | null;
  mask?: string | null;
  speed?: number | null;
  resumesupport?: string | number | null;
  preserve_time?: boolean | string | null;
  newer_only?: boolean | null;
  permissions?: string | null;
  eol?: string | null;
  host?: string | null;
  username?: string | null;
  remote_dir?: string | null;
  local_dir?: string | null;
}

export interface ActiveTabSummary {
  id: number | string;
  connected?: boolean;
  is_local?: boolean;
  host?: string;
  username?: string;
  remote_dir?: string;
  local_dir?: string;
  session?: { host?: string; username?: string };
}

export interface RemoteTransferTarget {
  id: string;
  label: string;
  host?: string;
  current?: boolean;
}

export interface CleanupLocation {
  id: string;
  label?: string;
  caption?: string;
  bytes?: number;
  path: string;
  exists?: boolean;
}

export interface TransferAndPreferencesDeps {
  $(id: string): TransferPreferencesDomElement | null;
  t(key: string, params?: Record<string, unknown>): string;
  state: {
    focusPane: string;
    local: { path: string };
    remote: { path: string };
  };
  tabId(): number | string | null;
  activeTab(): ActiveTabSummary | null | undefined;
  selectedNames(side: string): string[];
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(err: unknown, fallback: string): string;
  formatBytes(bytes: number): string;
  switchTab(name: string): void;
  refreshQueue(): unknown;
  getScriptEditorValue(id: string): string;
  setScriptEditorValue(id: string, value: string): void;
  normalizeScriptText(raw: string): string;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  readSettings?(): TransferSettingsShape;
  readPreferences?(): StoredPreferencesShape | null;
  onSettingsChanged?(settings: TransferSettingsShape, prefs: StoredPreferencesShape | null): void;
  confirmFn?(message: string): boolean;
  doc?: Document;
  initialRemoteTransferState?: { tab: number | string | null; names: string[]; targets: RemoteTransferTarget[] };
}

export const TRANSFER_DEFAULTS: TransferSettingsShape = {
  preset: '',
  transfer: '',
  filemask: '',
  speed: 0,
  resumesupport: '',
  resumeSize: 0,
  resume: false,
  preserveTime: true,
  newerOnly: false,
  append: false,
  noPermissions: false,
  priority: false,
};

const PRESET_OVERRIDE_FIELDS: Record<string, string> = {
  transferMode: 'transfer',
  prefTransfer: 'transfer',
  transferSpeed: 'speed',
  prefSpeed: 'speed',
  transferPreserveTime: 'preserve_time',
  prefPreserveTime: 'preserve_time',
  transferNewerOnly: 'newer_only',
  prefNewerOnly: 'newer_only',
  transferNoPermissions: 'no_permissions',
  prefNoPermissions: 'no_permissions',
};

export function createTransferAndPreferencesController(deps: TransferAndPreferencesDeps) {
  const {
    $, t, state, tabId, activeTab, selectedNames, openModal, closeModal,
    toast, errorMessage, formatBytes, switchTab, refreshQueue,
    getScriptEditorValue, setScriptEditorValue, normalizeScriptText,
    apiGet, apiPost,
  } = deps;
  const getDoc = (): Document | undefined =>
    deps.doc ?? (typeof document !== 'undefined' ? document : undefined);
  const askConfirm = (msg: string): boolean =>
    deps.confirmFn ? deps.confirmFn(msg) : confirm(msg);

  let localTransferSettings: TransferSettingsShape = Object.assign({}, TRANSFER_DEFAULTS);
  let pendingPresetOverrides = new Set<string>();
  let pendingPresetInherits = new Set<string>();
  let localPreferences: StoredPreferencesShape | null = null;

  const curSettings = (): TransferSettingsShape =>
    deps.readSettings ? deps.readSettings() : localTransferSettings;
  const curPrefs = (): StoredPreferencesShape | null =>
    deps.readPreferences ? deps.readPreferences() : localPreferences;
  const setSettingsAndPrefs = (
    nextSettings: TransferSettingsShape,
    nextPrefs: StoredPreferencesShape | null,
  ): void => {
    localTransferSettings = nextSettings;
    localPreferences = nextPrefs;
    deps.onSettingsChanged?.(nextSettings, nextPrefs);
  };
  const syncHost = (): void => {
    setSettingsAndPrefs(curSettings(), curPrefs());
  };

  const doc = getDoc();
  if (doc && typeof doc.addEventListener === 'function') {
    doc.addEventListener('change', (event: Event) => {
      const target = event.target as { id?: string; value?: string } | null;
      const field = target?.id ? PRESET_OVERRIDE_FIELDS[target.id] : undefined;
      if (!field) return;
      if (field === 'transfer' && !target?.value) {
        pendingPresetOverrides.delete(field);
        pendingPresetInherits.add(field);
      } else {
        pendingPresetInherits.delete(field);
        pendingPresetOverrides.add(field);
      }
    });
  }

  function presetOverrides(prefs: StoredPreferencesShape): string[] {
    if (Array.isArray(prefs.preset_overrides)) return prefs.preset_overrides.slice();
    const result: string[] = [];
    if (prefs.transfer && prefs.transfer !== 'binary') result.push('transfer');
    if (prefs.speed) result.push('speed');
    if (prefs.preserve_time === false) result.push('preserve_time');
    if (prefs.newer_only) result.push('newer_only');
    if (prefs.no_permissions) result.push('no_permissions');
    return result;
  }

  function mergedPresetOverrides(existing?: string[]): string[] {
    return Array.from(new Set([...(existing || []), ...pendingPresetOverrides]))
      .filter(field => !pendingPresetInherits.has(field));
  }

  function preferencesToSettings(prefs: StoredPreferencesShape): TransferSettingsShape {
    const rs = String(prefs.resumesupport || '');
    return {
      preset: prefs.preset || '',
      presetOverrides: presetOverrides(prefs),
      transfer: prefs.transfer || '',
      filemask: prefs.filemask || '',
      speed: prefs.speed || 0,
      resumesupport: rs,
      resumeSize: parseInt(rs, 10) || 0,
      resume: !!prefs.resume,
      preserveTime: prefs.preserve_time !== false,
      newerOnly: !!prefs.newer_only,
      append: !!prefs.append,
      noPermissions: !!prefs.no_permissions,
      priority: !!prefs.priority,
      permissions: prefs.permissions || '',
      preserveTimeDirs: !!prefs.preserve_time_dirs,
    };
  }

  function settingsToPreferences(settings: TransferSettingsShape): StoredPreferencesShape {
    return Object.assign({}, curPrefs() || {}, {
      preset: settings.preset || '',
      preset_overrides: settings.presetOverrides || [],
      transfer: settings.transfer || 'binary',
      filemask: settings.filemask || '',
      speed: settings.speed || 0,
      resumesupport: settings.resumesupport || '',
      resume: !!settings.resume,
      preserve_time: settings.preserveTime !== false,
      newer_only: !!settings.newerOnly,
      append: !!settings.append,
      no_permissions: !!settings.noPermissions,
      priority: !!settings.priority,
      permissions: settings.permissions || '',
      preserve_time_dirs: !!settings.preserveTimeDirs,
      confirm_overwrite: !curPrefs() || curPrefs()!.confirm_overwrite !== false,
      confirm_delete: !curPrefs() || curPrefs()!.confirm_delete !== false,
    });
  }

  async function loadTransferSettings(): Promise<TransferSettingsShape> {
    const result = await apiGet<{ success?: boolean; preferences?: StoredPreferencesShape }>('/api/preferences');
    if (result && result.success && result.preferences) {
      const nextPrefs = result.preferences;
      setSettingsAndPrefs(preferencesToSettings(nextPrefs), nextPrefs);
    }
    return curSettings();
  }

  async function persistTransferSettings(): Promise<boolean> {
    const result = await apiPost<{ success?: boolean; error?: unknown; preferences?: StoredPreferencesShape }>(
      '/api/preferences',
      { action: 'save', preferences: settingsToPreferences(curSettings()) },
    );
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot store the transfer settings.')), true);
      return false;
    }
    setSettingsAndPrefs(curSettings(), result.preferences ?? null);
    return true;
  }

  let transferPresets: TransferPresetRecord[] = [];
  let matchedTransferPresetName = '';
  let selectedPresetPreserveDirs = false;

  function transferPresetPermissionsChanged(): void {
    const perm = ($('transferPresetPermissions') && $('transferPresetPermissions')!.value) || '';
    const modeRow = $('transferPresetModeRow');
    if (modeRow) {
      modeRow.style.display = perm === 'mode' ? 'flex' : 'none';
    }
    const noPerms = $('transferNoPermissions');
    if (noPerms) {
      if (perm === 'off') noPerms.checked = true;
      else if (perm === 'fromfile' || perm === 'mode') noPerms.checked = false;
    }
  }

  function clearTransferPresetRuleFields(): void {
    selectedPresetPreserveDirs = false;
    const summary = $('transferPresetSummary');
    if (summary) {
      summary.textContent = '';
      summary.style.display = 'none';
    }
    if ($('transferPresetPermissions')) $('transferPresetPermissions')!.value = '';
    if ($('transferPresetModeOctal')) $('transferPresetModeOctal')!.value = '';
    if ($('transferPresetModeRow')) $('transferPresetModeRow')!.style.display = 'none';
    if ($('transferPresetEol')) $('transferPresetEol')!.value = '';
    if ($('transferPresetHost')) $('transferPresetHost')!.value = '';
    if ($('transferPresetUser')) $('transferPresetUser')!.value = '';
    if ($('transferPresetRemoteDir')) $('transferPresetRemoteDir')!.value = '';
    if ($('transferPresetLocalDir')) $('transferPresetLocalDir')!.value = '';
  }

  function fillPresetRulesFromActiveTab(): void {
    const tab = activeTab();
    if (!tab) { toast(t('Not connected.'), true); return; }
    const host = tab.host || (tab.session && tab.session.host) || '';
    const user = tab.username || (tab.session && tab.session.username) || '';
    const remoteDir = (!tab.is_local && (state.remote.path || tab.remote_dir)) || '';
    const localDir = state.local.path || tab.local_dir || '';
    if ($('transferPresetHost') && host) $('transferPresetHost')!.value = host;
    if ($('transferPresetUser') && user) $('transferPresetUser')!.value = user;
    if ($('transferPresetRemoteDir') && remoteDir) $('transferPresetRemoteDir')!.value = remoteDir;
    if ($('transferPresetLocalDir') && localDir) $('transferPresetLocalDir')!.value = localDir;
    if ($('transferPresetRulesDetails')) $('transferPresetRulesDetails')!.open = true;
  }

  function applyMatchedTransferPreset(): void {
    const sel = $('transferPresetSelect');
    if (!matchedTransferPresetName || !sel) return;
    sel.value = matchedTransferPresetName;
    selectTransferPreset();
  }

  function renderMatchedTransferPresetHint(): void {
    const hint = $('transferPresetMatchedHint');
    const d = getDoc();
    if (!hint || !d) return;
    hint.innerHTML = '';
    if (!matchedTransferPresetName) {
      hint.style.display = 'none';
      return;
    }
    hint.style.display = 'flex';
    const span = d.createElement('span');
    span.textContent = t('Auto-matched preset for this session: {name}', { name: matchedTransferPresetName });
    hint.appendChild(span);
    const btn = d.createElement('button');
    btn.type = 'button';
    btn.className = 'btn tiny';
    btn.textContent = t('Apply');
    btn.onclick = () => applyMatchedTransferPreset();
    hint.appendChild(btn);
  }

  function selectStoredTransferPreset(select: TransferPreferencesDomElement | null, name: string): void {
    const d = getDoc();
    if (!select || !d) return;
    const selected = name || '';
    const opts = select.options ? Array.from(select.options) : [];
    if (selected && !opts.some(option => option.value === selected)) {
      const unavailable = d.createElement('option');
      unavailable.value = selected;
      unavailable.textContent = t('Unavailable preset: {name}', { name: selected });
      select.appendChild(unavailable);
    }
    select.value = selected;
  }

  async function loadTransferPresets(): Promise<void> {
    const tid = tabId();
    const selNames = selectedNames(state.focusPane);
    const firstSelected = selNames.length ? selNames[0] : '';
    const params: string[] = [];
    if (tid) params.push('tab=' + encodeURIComponent(String(tid)));
    if (firstSelected) params.push('filename=' + encodeURIComponent(firstSelected));
    const data = await apiGet<{
      success?: boolean;
      presets?: TransferPresetRecord[];
      matched?: string | { name?: string } | null;
    }>('/api/presets' + (params.length ? '?' + params.join('&') : ''));
    if (!data || !data.success || !Array.isArray(data.presets)) return;
    transferPresets = data.presets;
    matchedTransferPresetName = typeof data.matched === 'string'
      ? data.matched.trim()
      : ((data.matched && data.matched.name) ? String(data.matched.name) : '');
    renderMatchedTransferPresetHint();
    const d = getDoc();
    if (!d) return;
    const sel = $('transferPresetSelect');
    if (sel) {
      const current = sel.value || curSettings().preset || '';
      sel.innerHTML = '';
      const noneOpt = d.createElement('option');
      noneOpt.value = '';
      noneOpt.textContent = t('Automatic (site and matching rules)');
      sel.appendChild(noneOpt);
      const offOpt = d.createElement('option');
      offOpt.value = 'off';
      offOpt.textContent = t('None (manual settings)');
      sel.appendChild(offOpt);
      for (const preset of transferPresets) {
        if (!preset || !preset.name) continue;
        const opt = d.createElement('option');
        opt.value = preset.name;
        opt.textContent = preset.name;
        sel.appendChild(opt);
      }
      selectStoredTransferPreset(sel, current);
    }
    const dl = $('transferPresetDatalist');
    if (dl) {
      dl.innerHTML = '';
      for (const preset of transferPresets) {
        if (!preset || !preset.name) continue;
        const opt = d.createElement('option');
        opt.value = preset.name;
        dl.appendChild(opt);
      }
    }
  }

  function populatePresetRuleFields(preset: TransferPresetRecord | null | undefined, syncNoPermissions: boolean): void {
    if (!preset) {
      clearTransferPresetRuleFields();
      return;
    }
    const summary = $('transferPresetSummary');
    if (summary) {
      if (preset.description) {
        summary.textContent = preset.description;
        summary.style.display = 'block';
      } else {
        summary.textContent = '';
        summary.style.display = 'none';
      }
    }
    selectedPresetPreserveDirs = typeof preset.preserve_time === 'string'
      && preset.preserve_time.toLowerCase() === 'all';
    const permEl = $('transferPresetPermissions');
    if (permEl) {
      const perms = String(preset.permissions || '').trim();
      if (!perms) {
        permEl.value = '';
        if ($('transferPresetModeOctal')) $('transferPresetModeOctal')!.value = '';
      } else if (perms === 'off' || perms === 'fromfile') {
        permEl.value = perms;
        if ($('transferPresetModeOctal')) $('transferPresetModeOctal')!.value = '';
      } else {
        permEl.value = 'mode';
        if ($('transferPresetModeOctal')) $('transferPresetModeOctal')!.value = perms;
      }
      if ($('transferPresetModeRow')) {
        $('transferPresetModeRow')!.style.display = permEl.value === 'mode' ? 'flex' : 'none';
      }
      if (syncNoPermissions) transferPresetPermissionsChanged();
    }
    if ($('transferPresetEol')) $('transferPresetEol')!.value = preset.eol || '';
    if ($('transferPresetHost')) $('transferPresetHost')!.value = preset.host || '';
    if ($('transferPresetUser')) $('transferPresetUser')!.value = preset.username || '';
    if ($('transferPresetRemoteDir')) $('transferPresetRemoteDir')!.value = preset.remote_dir || '';
    if ($('transferPresetLocalDir')) $('transferPresetLocalDir')!.value = preset.local_dir || '';
  }

  function resumeSupportChanged(): void {
    const row = $('transferResumeSizeRow');
    const sup = $('transferResumeSupport');
    if (row && sup) {
      row.style.display = sup.value === 'size' ? 'flex' : 'none';
    }
  }

  function selectTransferPreset(): void {
    const name = ($('transferPresetSelect') && $('transferPresetSelect')!.value) || '';
    if ($('transferPresetName')) $('transferPresetName')!.value = name === 'off' ? '' : name;
    curSettings().preset = name;
    syncHost();
    if (!name || name === 'off') {
      curSettings().permissions = '';
      curSettings().preserveTimeDirs = false;
      syncHost();
      clearTransferPresetRuleFields();
      return;
    }
    const preset = transferPresets.find(p => p && p.name === name);
    if (!preset) {
      clearTransferPresetRuleFields();
      return;
    }
    if (preset.transfer !== undefined && preset.transfer !== null && $('transferMode')) {
      $('transferMode')!.value = preset.transfer || '';
    }
    const maskValue = (preset.filemask !== undefined && preset.filemask !== null)
      ? preset.filemask
      : (preset.mask || '');
    if ($('transferMask')) $('transferMask')!.value = maskValue || '';
    if (preset.speed !== undefined && preset.speed !== null && $('transferSpeed')) {
      $('transferSpeed')!.value = String(preset.speed || 0);
    }
    if (preset.resumesupport !== undefined && preset.resumesupport !== null) {
      const rs = String(preset.resumesupport || '');
      const numeric = /^[0-9]+$/.test(rs);
      if ($('transferResumeSupport')) $('transferResumeSupport')!.value = numeric ? 'size' : rs;
      if (numeric && $('transferResumeSize')) $('transferResumeSize')!.value = String(parseInt(rs, 10));
      resumeSupportChanged();
    }
    if (typeof preset.preserve_time === 'boolean' && $('transferPreserveTime')) {
      $('transferPreserveTime')!.checked = preset.preserve_time;
    } else if (typeof preset.preserve_time === 'string' && $('transferPreserveTime')) {
      const pt = preset.preserve_time.toLowerCase();
      if (pt === 'on' || pt === 'all') $('transferPreserveTime')!.checked = true;
      else if (pt === 'off') $('transferPreserveTime')!.checked = false;
    }
    if (typeof preset.newer_only === 'boolean' && $('transferNewerOnly')) {
      $('transferNewerOnly')!.checked = preset.newer_only;
    }
    populatePresetRuleFields(preset, true);
    const presetPerms = String(preset.permissions || '').trim();
    curSettings().permissions = presetPerms;
    curSettings().preserveTimeDirs = Boolean($('transferPreserveTime')?.checked) && !!selectedPresetPreserveDirs;
    syncHost();
  }

  async function saveCurrentTransferPreset(): Promise<void> {
    const name = (($('transferPresetName') && $('transferPresetName')!.value) || '').trim();
    if (!name) { toast(t('A preset name is required.'), true); return; }
    const support = $('transferResumeSupport')!.value;
    const resumeSize = parseInt($('transferResumeSize')!.value, 10) || 0;
    const permChoice = ($('transferPresetPermissions') && $('transferPresetPermissions')!.value) || '';
    let permissions = '';
    if (permChoice === 'mode') {
      const octal = (($('transferPresetModeOctal') && $('transferPresetModeOctal')!.value) || '').trim();
      if (!/^[0-7]{1,4}$/.test(octal)) {
        toast(t('Enter an octal permission mode such as 0644.'), true);
        return;
      }
      permissions = octal;
    } else if (permChoice === 'off' || permChoice === 'fromfile') {
      permissions = permChoice;
    } else if ($('transferNoPermissions') && $('transferNoPermissions')!.checked) {
      permissions = 'off';
    }
    const maskText = $('transferMask')!.value.trim();
    const payload = {
      name,
      transfer: $('transferMode')!.value || '',
      filemask: maskText,
      mask: maskText,
      speed: parseInt($('transferSpeed')!.value, 10) || 0,
      resumesupport: support === 'size' ? String(resumeSize) : support,
      preserve_time: $('transferPreserveTime')!.checked
        ? (selectedPresetPreserveDirs ? 'all' : 'on') : 'off',
      newer_only: $('transferNewerOnly')!.checked,
      permissions,
      eol: ($('transferPresetEol') && $('transferPresetEol')!.value) || '',
      host: (($('transferPresetHost') && $('transferPresetHost')!.value) || '').trim(),
      username: (($('transferPresetUser') && $('transferPresetUser')!.value) || '').trim(),
      remote_dir: (($('transferPresetRemoteDir') && $('transferPresetRemoteDir')!.value) || '').trim(),
      local_dir: (($('transferPresetLocalDir') && $('transferPresetLocalDir')!.value) || '').trim(),
    };
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/presets/save', payload);
    if (!result || !result.success) {
      toast(errorMessage(result && result.error, t('Cannot save the transfer preset.')), true);
      return;
    }
    curSettings().preset = name;
    syncHost();
    await loadTransferPresets();
    if ($('transferPresetName')) $('transferPresetName')!.value = name;
    const sel = $('transferPresetSelect');
    if (sel) {
      sel.value = name;
      if (sel.value === name) selectTransferPreset();
    }
    toast(t('Saved preset "{name}".', { name }));
  }

  async function deleteSelectedTransferPreset(): Promise<void> {
    const name = (($('transferPresetName') && $('transferPresetName')!.value)
      || ($('transferPresetSelect') && $('transferPresetSelect')!.value) || '').trim();
    if (!name) { toast(t('Select a preset first.'), true); return; }
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/presets/delete', { name });
    if (!result || !result.success) {
      toast(errorMessage(result && result.error, t('Cannot delete the transfer preset.')), true);
      return;
    }
    if (curSettings().preset === name) curSettings().preset = '';
    syncHost();
    if ($('transferPresetName')) $('transferPresetName')!.value = '';
    clearTransferPresetRuleFields();
    await loadTransferPresets();
    toast(t('Deleted preset "{name}".', { name }));
  }

  function openTransferSettings(): void {
    pendingPresetOverrides = new Set();
    pendingPresetInherits = new Set();
    clearTransferPresetRuleFields();
    if (curSettings().permissions && $('transferPresetPermissions')) {
      const p = String(curSettings().permissions).trim();
      if (p === 'off' || p === 'fromfile') {
        $('transferPresetPermissions')!.value = p;
      } else {
        $('transferPresetPermissions')!.value = 'mode';
        if ($('transferPresetModeOctal')) $('transferPresetModeOctal')!.value = p;
        if ($('transferPresetModeRow')) $('transferPresetModeRow')!.style.display = 'flex';
      }
    }
    if (curSettings().preserveTimeDirs) selectedPresetPreserveDirs = true;
    void loadTransferPresets().then(() => {
      if (curSettings().preset && $('transferPresetSelect')) {
        selectStoredTransferPreset($('transferPresetSelect'), curSettings().preset);
        const matched = transferPresets.find(p => p && p.name === curSettings().preset);
        if (matched) populatePresetRuleFields(matched, false);
      }
    });
    selectStoredTransferPreset($('transferPresetSelect'), curSettings().preset);
    if ($('transferPresetName')) {
      $('transferPresetName')!.value = curSettings().preset === 'off' ? '' : (curSettings().preset || '');
    }
    $('transferMode')!.value = (curSettings().presetOverrides || []).includes('transfer')
      ? (curSettings().transfer || 'binary') : '';
    $('transferMask')!.value = curSettings().filemask || '';
    $('transferSpeed')!.value = String(curSettings().speed || 0);
    const resumeSupport = String(curSettings().resumesupport || '');
    const numericSupport = /^[0-9]+$/.test(resumeSupport);
    $('transferResumeSupport')!.value = numericSupport ? 'size' : resumeSupport;
    $('transferResumeSize')!.value = String(numericSupport
      ? parseInt(resumeSupport, 10) : (curSettings().resumeSize || 0));
    $('transferResume')!.checked = !!curSettings().resume;
    $('transferPreserveTime')!.checked = curSettings().preserveTime !== false;
    $('transferNewerOnly')!.checked = !!curSettings().newerOnly;
    $('transferAppend')!.checked = !!curSettings().append;
    $('transferNoPermissions')!.checked = !!curSettings().noPermissions;
    $('transferPriority')!.checked = !!curSettings().priority;
    resumeSupportChanged();
    openModal('transferModal');
  }

  async function saveTransferSettings(): Promise<void> {
    const speed = parseInt($('transferSpeed')!.value, 10) || 0;
    const resumeSize = parseInt($('transferResumeSize')!.value, 10) || 0;
    if (speed < 0 || speed > 100000000) {
      toast(t('The speed limit must be between 0 and 100000000 KiB/s.'), true);
      return;
    }
    if (resumeSize < 0) {
      toast(t('The resume size cannot be negative.'), true);
      return;
    }
    const permChoice = ($('transferPresetPermissions') && $('transferPresetPermissions')!.value) || '';
    let permissions = '';
    if ($('transferNoPermissions')!.checked) {
      permissions = 'off';
    } else if (permChoice === 'mode') {
      const octal = (($('transferPresetModeOctal') && $('transferPresetModeOctal')!.value) || '').trim();
      if (!/^[0-7]{1,4}$/.test(octal)) {
        toast(t('Enter an octal permission mode such as 0644.'), true);
        return;
      }
      permissions = octal;
    } else if (permChoice === 'fromfile') {
      permissions = 'fromfile';
    }
    const support = $('transferResumeSupport')!.value;
    const selectedPreset = ($('transferPresetSelect') && $('transferPresetSelect')!.value) || '';
    const preserveTime = $('transferPreserveTime')!.checked;
    setSettingsAndPrefs({
      preset: selectedPreset,
      presetOverrides: mergedPresetOverrides(curSettings().presetOverrides),
      transfer: $('transferMode')!.value,
      filemask: $('transferMask')!.value.trim(),
      speed,
      resumesupport: support === 'size' ? String(resumeSize) : support,
      resumeSize,
      resume: $('transferResume')!.checked,
      preserveTime,
      preserveTimeDirs: preserveTime && !!selectedPresetPreserveDirs,
      newerOnly: $('transferNewerOnly')!.checked,
      append: $('transferAppend')!.checked,
      noPermissions: $('transferNoPermissions')!.checked,
      permissions,
      priority: $('transferPriority')!.checked,
    }, curPrefs());
    if (!await persistTransferSettings()) return;
    closeModal('transferModal');
    toast(t('Transfer settings saved.'));
  }

  async function resetTransferSettings(): Promise<void> {
    pendingPresetOverrides = new Set();
    pendingPresetInherits = new Set();
    setSettingsAndPrefs(Object.assign({}, TRANSFER_DEFAULTS, { presetOverrides: [] }), curPrefs());
    if (!await persistTransferSettings()) return;
    openTransferSettings();
    toast(t('Transfer settings restored to their defaults.'));
  }

  function transferOptions(): Record<string, unknown> {
    const opts: Record<string, unknown> = {
      resume: !!curSettings().resume,
      recursive: true,
      filemask: curSettings().filemask || '',
      append: !!curSettings().append,
      resumesupport: curSettings().resumesupport || '',
      priority: !!curSettings().priority,
    };
    const overrides = curSettings().presetOverrides || [];
    if (overrides.includes('transfer')) opts.transfer = curSettings().transfer || 'binary';
    if (overrides.includes('speed')) opts.speed = curSettings().speed || 0;
    if (overrides.includes('preserve_time')) opts.preserve_time = curSettings().preserveTime !== false;
    if (overrides.includes('newer_only')) opts.newer_only = !!curSettings().newerOnly;
    if (overrides.includes('no_permissions')) opts.no_permissions = !!curSettings().noPermissions;
    if (curSettings().permissions) opts.permissions = curSettings().permissions;
    if (curSettings().preserveTimeDirs && curSettings().preserveTime !== false) {
      opts.preserve_time_dirs = true;
    }
    if (curSettings().preset) opts.preset = curSettings().preset;
    return opts;
  }

  function prefResumeSupportChanged(): void {
    const row = $('prefResumeSizeRow');
    const sup = $('prefResumeSupport');
    if (row && sup) {
      row.style.display = sup.value === 'size' ? 'flex' : 'none';
    }
  }

  function fillPreferencesForm(prefs: StoredPreferencesShape): void {
    $('prefTransfer')!.value = presetOverrides(prefs).includes('transfer') ? (prefs.transfer || 'binary') : '';
    $('prefFilemask')!.value = prefs.filemask || '';
    $('prefSpeed')!.value = String(prefs.speed || 0);
    if ($('prefResumeSupport') && $('prefResumeSize')) {
      const rs = String(prefs.resumesupport || '');
      const numericRs = /^[0-9]+$/.test(rs);
      $('prefResumeSupport')!.value = numericRs ? 'size' : rs;
      $('prefResumeSize')!.value = String(numericRs ? parseInt(rs, 10) : 0);
      prefResumeSupportChanged();
    }
    $('prefResume')!.checked = !!prefs.resume;
    $('prefPreserveTime')!.checked = prefs.preserve_time !== false;
    $('prefNewerOnly')!.checked = !!prefs.newer_only;
    $('prefAppend')!.checked = !!prefs.append;
    $('prefNoPermissions')!.checked = !!prefs.no_permissions;
    $('prefPriority')!.checked = !!prefs.priority;
    $('prefConfirmOverwrite')!.checked = prefs.confirm_overwrite !== false;
    $('prefConfirmDelete')!.checked = prefs.confirm_delete !== false;
    if ($('prefXmlLogEnabled')) $('prefXmlLogEnabled')!.checked = !!prefs.xml_log_enabled;
    if ($('prefXmlLogPath')) $('prefXmlLogPath')!.value = prefs.xml_log_path || '';
  }

  function preferencesFromForm(): StoredPreferencesShape {
    let resumesupport = curPrefs()?.resumesupport || '';
    if ($('prefResumeSupport')) {
      const sup = $('prefResumeSupport')!.value;
      const sz = Math.max(0, parseInt(($('prefResumeSize') && $('prefResumeSize')!.value) || '0', 10) || 0);
      resumesupport = sup === 'size' ? String(sz) : sup;
    }
    return Object.assign({}, curPrefs() || {}, {
      preset_overrides: mergedPresetOverrides(presetOverrides(curPrefs() || {})),
      transfer: $('prefTransfer')!.value || 'binary',
      filemask: $('prefFilemask')!.value.trim(),
      speed: parseInt($('prefSpeed')!.value, 10) || 0,
      resumesupport,
      resume: $('prefResume')!.checked,
      preserve_time: $('prefPreserveTime')!.checked,
      newer_only: $('prefNewerOnly')!.checked,
      append: $('prefAppend')!.checked,
      no_permissions: $('prefNoPermissions')!.checked,
      priority: $('prefPriority')!.checked,
      confirm_overwrite: $('prefConfirmOverwrite')!.checked,
      confirm_delete: $('prefConfirmDelete')!.checked,
      xml_log_enabled: !!($('prefXmlLogEnabled') && $('prefXmlLogEnabled')!.checked),
      xml_log_path: (($('prefXmlLogPath') && $('prefXmlLogPath')!.value) || '').trim(),
    });
  }

  async function refreshXmlLogViewer(): Promise<void> {
    const data = await apiGet<{
      success?: boolean;
      error?: unknown;
      path?: string;
      size?: number;
      enabled?: boolean;
      exists?: boolean;
      content?: string;
    }>('/api/logs/xml');
    if (!data || !data.success) {
      toast(errorMessage(data && data.error, t('Cannot read the XML action log.')), true);
      return;
    }
    if ($('xmlLogMeta')) {
      $('xmlLogMeta')!.textContent = t('File: {path} ({size} bytes){status}', {
        path: data.path || 'session-actions.xml',
        size: data.size || 0,
        status: data.enabled ? '' : ' ' + t('(disabled in Preferences)'),
      });
    }
    if ($('xmlLogContent')) {
      $('xmlLogContent')!.textContent = data.exists && data.content
        ? data.content
        : t('No XML action log entries recorded yet.');
    }
  }

  async function openXmlLogViewer(): Promise<void> {
    await refreshXmlLogViewer();
    openModal('xmlLogModal');
  }

  async function clearXmlLogFile(): Promise<void> {
    if (!askConfirm(t('Clear the XML action log file?'))) return;
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/logs/xml/clear', {});
    if (!result || !result.success) {
      toast(errorMessage(result && result.error, t('Error')), true);
      return;
    }
    await refreshXmlLogViewer();
    toast(t('XML action log cleared.'));
  }

  const prefInstallScriptMeta = {
    target: 'mosh',
    savedScript: '',
    defaultScript: '',
    isCustom: false,
  };

  function updatePrefInstallScriptToolbarState(): void {
    const current = getScriptEditorValue('prefInstallScriptEditor');
    const saved = normalizeScriptText(prefInstallScriptMeta.savedScript || '');
    const def = normalizeScriptText(prefInstallScriptMeta.defaultScript || saved);
    const modified = !!current && current !== saved;
    const stateEl = $('prefInstallScriptState');
    const saveBtn = $('prefSaveInstallScriptBtn');
    const resetBtn = $('prefResetInstallScriptBtn');
    if (stateEl) {
      if (!current.trim()) stateEl.textContent = '';
      else if (modified) stateEl.textContent = t('Edited (unsaved)');
      else if (prefInstallScriptMeta.isCustom) stateEl.textContent = t('Custom saved script');
      else stateEl.textContent = t('Default script');
    }
    if (saveBtn) saveBtn.disabled = !current.trim() || (!modified && !prefInstallScriptMeta.isCustom);
    if (resetBtn) resetBtn.disabled = (!def || (current === def && !prefInstallScriptMeta.isCustom));
  }

  function onPrefInstallScriptInput(): void {
    const el = $('prefInstallScriptEditor');
    if (el) el.textContent = el.value;
    updatePrefInstallScriptToolbarState();
  }

  async function loadPrefInstallScriptTarget(): Promise<void> {
    const sel = $('prefInstallScriptTarget');
    const target = (sel && sel.value) || 'mosh';
    prefInstallScriptMeta.target = target;
    try {
      const data = target === 'mosh'
        ? await apiGet<{ success?: boolean; install_script?: string; default_install_script?: string; is_custom?: boolean }>('/api/mosh/install-script')
        : await apiGet<{ success?: boolean; install_script?: string; default_install_script?: string; is_custom?: boolean }>('/api/desktop/install-script?kind=' + encodeURIComponent(target));
      if (data && data.success) {
        const resolved = normalizeScriptText(data.install_script || '');
        prefInstallScriptMeta.savedScript = resolved;
        prefInstallScriptMeta.defaultScript = normalizeScriptText(data.default_install_script || resolved);
        prefInstallScriptMeta.isCustom = !!data.is_custom;
        setScriptEditorValue('prefInstallScriptEditor', resolved);
      }
    } catch {
      // Leave current editor contents intact if offline in unit fixtures.
    }
    updatePrefInstallScriptToolbarState();
  }

  async function savePrefInstallScript(): Promise<boolean> {
    const target = ($('prefInstallScriptTarget') && $('prefInstallScriptTarget')!.value) || 'mosh';
    const script = getScriptEditorValue('prefInstallScriptEditor');
    if (!script.trim() || script.includes('\0')) {
      $('preferencesStatus')!.textContent = t('Installer script must not be empty.');
      return false;
    }
    const data = target === 'mosh'
      ? await apiPost<{ success?: boolean; error?: unknown; install_script?: string; default_install_script?: string; is_custom?: boolean }>('/api/mosh/install-script', { script })
      : await apiPost<{ success?: boolean; error?: unknown; install_script?: string; default_install_script?: string; is_custom?: boolean }>('/api/desktop/install-script', { kind: target, script });
    if (!data || !data.success) {
      $('preferencesStatus')!.textContent = errorMessage(data && data.error,
        t('Cannot store the custom installer script.'));
      return false;
    }
    const resolved = normalizeScriptText(data.install_script || script);
    prefInstallScriptMeta.savedScript = resolved;
    prefInstallScriptMeta.defaultScript = normalizeScriptText(data.default_install_script || prefInstallScriptMeta.defaultScript || resolved);
    prefInstallScriptMeta.isCustom = !!data.is_custom;
    if (curPrefs()) {
      const map = Object.assign({}, curPrefs()!.custom_install_scripts || {});
      if (data.is_custom) map[target] = resolved;
      else delete map[target];
      setSettingsAndPrefs(curSettings(), Object.assign({}, curPrefs()!, { custom_install_scripts: map }));
    }
    setScriptEditorValue('prefInstallScriptEditor', resolved);
    updatePrefInstallScriptToolbarState();
    $('preferencesStatus')!.textContent = '';
    toast(data.is_custom ? t('Custom installer script saved.') : t('Default installer script restored.'));
    return true;
  }

  async function resetPrefInstallScript(): Promise<boolean> {
    const target = ($('prefInstallScriptTarget') && $('prefInstallScriptTarget')!.value) || 'mosh';
    const data = target === 'mosh'
      ? await apiPost<{ success?: boolean; error?: unknown; install_script?: string; default_install_script?: string }>('/api/mosh/install-script', { reset: true })
      : await apiPost<{ success?: boolean; error?: unknown; install_script?: string; default_install_script?: string }>('/api/desktop/install-script', { kind: target, reset: true });
    if (!data || !data.success) {
      $('preferencesStatus')!.textContent = errorMessage(data && data.error,
        t('Cannot store the custom installer script.'));
      return false;
    }
    const resolved = normalizeScriptText(data.install_script || prefInstallScriptMeta.defaultScript || '');
    prefInstallScriptMeta.savedScript = resolved;
    prefInstallScriptMeta.defaultScript = normalizeScriptText(data.default_install_script || resolved);
    prefInstallScriptMeta.isCustom = false;
    if (curPrefs()?.custom_install_scripts) {
      const map = Object.assign({}, curPrefs()!.custom_install_scripts);
      delete map[target];
      setSettingsAndPrefs(curSettings(), Object.assign({}, curPrefs()!, { custom_install_scripts: map }));
    }
    setScriptEditorValue('prefInstallScriptEditor', resolved);
    updatePrefInstallScriptToolbarState();
    $('preferencesStatus')!.textContent = '';
    toast(t('Default installer script restored.'));
    return true;
  }

  function switchPrefTab(name: string): void {
    const map: Record<string, [string, string]> = {
      transfers: ['prefTabTransfersBtn', 'prefTabTransfers'],
      safety: ['prefTabSafetyBtn', 'prefTabSafety'],
      scripts: ['prefTabScriptsBtn', 'prefTabScripts'],
    };
    Object.entries(map).forEach(([key, [btnId, paneId]]) => {
      const active = key === name;
      const btn = $(btnId);
      if (btn) {
        btn.classList.toggle('active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      const pane = $(paneId);
      if (pane) pane.classList.toggle('active', active);
    });
  }

  async function openPreferences(): Promise<void> {
    pendingPresetOverrides = new Set();
    pendingPresetInherits = new Set();
    if (!curPrefs()) await loadTransferSettings();
    fillPreferencesForm(curPrefs() || {});
    $('preferencesStatus')!.textContent = '';
    switchPrefTab('transfers');
    openModal('preferencesModal');
    await loadPrefInstallScriptTarget();
  }

  async function savePreferences(): Promise<void> {
    const result = await apiPost<{ success?: boolean; error?: unknown; preferences?: StoredPreferencesShape }>(
      '/api/preferences',
      { action: 'save', preferences: preferencesFromForm() },
    );
    if (!result.success) {
      $('preferencesStatus')!.textContent = errorMessage(result.error,
        t('Cannot store the preferences.'));
      return;
    }
    const nextPrefs = result.preferences ?? null;
    setSettingsAndPrefs(preferencesToSettings(nextPrefs || {}), nextPrefs);
    closeModal('preferencesModal');
    toast(t('Preferences saved.'));
  }

  async function resetPreferences(): Promise<void> {
    pendingPresetOverrides = new Set();
    pendingPresetInherits = new Set();
    const result = await apiPost<{ success?: boolean; error?: unknown; preferences?: StoredPreferencesShape }>(
      '/api/preferences',
      { action: 'reset' },
    );
    if (!result.success) {
      $('preferencesStatus')!.textContent = errorMessage(result.error,
        t('Cannot store the preferences.'));
      return;
    }
    const nextPrefs = result.preferences ?? null;
    setSettingsAndPrefs(preferencesToSettings(nextPrefs || {}), nextPrefs);
    fillPreferencesForm(nextPrefs || {});
    await loadPrefInstallScriptTarget();
    toast(t('Preferences restored to their defaults.'));
  }

  let cleanupLocations: CleanupLocation[] = [];

  function renderCleanup(): void {
    const list = $('cleanupList');
    const d = getDoc();
    if (!list || !d) return;
    list.innerHTML = '';
    for (const location of cleanupLocations) {
      const row = d.createElement('label');
      row.className = 'form-row';
      const box = d.createElement('input');
      box.type = 'checkbox';
      box.dataset.id = location.id;
      box.checked = !!location.exists;
      box.disabled = !location.exists;
      const text = d.createElement('span');
      const caption = location.label || location.caption || location.id;
      const size = typeof location.bytes === 'number' && location.bytes > 0
        ? ' (' + formatBytes(location.bytes) + ')'
        : '';
      text.textContent = caption + size + ' \u2014 ' + location.path;
      row.appendChild(box);
      row.appendChild(text);
      list.appendChild(row);
    }
  }

  async function openCleanup(): Promise<void> {
    const result = await apiGet<{ success?: boolean; error?: unknown; locations?: CleanupLocation[]; any?: boolean }>('/api/cleanup');
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot read the stored data.')), true);
      return;
    }
    cleanupLocations = result.locations || [];
    renderCleanup();
    $('cleanupStatus')!.textContent = result.any ? '' :
      t('There is no stored data to remove.');
    openModal('cleanupModal');
  }

  function toggleCleanupAll(): void {
    const boxes = Array.from($('cleanupList')!.querySelectorAll('input[type=checkbox]'))
      .filter(box => !box.disabled);
    const all = Boolean(boxes.length && boxes.every(box => box.checked));
    boxes.forEach(box => { box.checked = !all; });
  }

  async function runCleanup(): Promise<void> {
    const ids = Array.from($('cleanupList')!.querySelectorAll('input[type=checkbox]'))
      .filter(box => box.checked && !box.disabled)
      .map(box => box.dataset.id)
      .filter((id): id is string => Boolean(id));
    if (!ids.length) {
      $('cleanupStatus')!.textContent = t('Select at least one item to remove.');
      return;
    }
    if (!askConfirm(t('Remove {count} stored item(s)?\n\nThis cannot be undone.',
      { count: ids.length }))) {
      return;
    }
    const result = await apiPost<{
      success?: boolean;
      error?: unknown;
      locations?: CleanupLocation[];
      removed?: Array<{ removed?: boolean; error?: string }>;
    }>('/api/cleanup', { ids, confirm: true });
    if (!result.success) {
      $('cleanupStatus')!.textContent = errorMessage(result.error,
        t('Cannot remove the stored data.'));
      return;
    }
    cleanupLocations = result.locations || [];
    renderCleanup();
    const removed = (result.removed || []).filter(item => item.removed).length;
    const failed = (result.removed || []).filter(item => item.error);
    $('cleanupStatus')!.textContent = failed.length
      ? failed.map(item => item.error).join(' ')
      : t('{count} stored item(s) removed.', { count: removed });
    toast(t('{count} stored item(s) removed.', { count: removed }));
  }

  let remoteTransferState: { tab: number | string | null; names: string[]; targets: RemoteTransferTarget[] } =
    deps.initialRemoteTransferState ?? { tab: null, names: [], targets: [] };

  function remoteTransferTargetChanged(): void {
    const target = remoteTransferState.targets.find(
      item => item.id === $('remoteTransferTarget')!.value,
    );
    const hint = $('remoteTransferHint')!;
    if (!target) { hint.textContent = ''; return; }
    hint.textContent = target.current
      ? t('A copy inside the current session is done by the server; the file bytes are not downloaded and uploaded again. A move inside the session is also performed by the server.')
      : t('Another session is copied through a temporary local download: each file is downloaded to a private temporary directory, uploaded to the target and then removed. Cross-session moves are not transactional.');
  }

  async function openRemoteTransfer(): Promise<void> {
    const tab = activeTab();
    if (!tab || !tab.connected || tab.is_local) {
      toast(t('Open a connected remote tab first.'), true);
      return;
    }
    const names = selectedNames('remote');
    if (!names.length) {
      toast(t('Select the files to copy in the remote panel first.'), true);
      return;
    }
    const result = await apiGet<{ success?: boolean; error?: unknown; targets?: RemoteTransferTarget[] }>(
      '/api/remote/transfer/targets?tab=' + encodeURIComponent(String(tab.id)),
    );
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot list the copy targets.')), true);
      return;
    }
    remoteTransferState = { tab: tab.id, names, targets: result.targets || [] };
    const select = $('remoteTransferTarget')!;
    const d = getDoc();
    select.innerHTML = '';
    if (d) {
      for (const target of remoteTransferState.targets) {
        const option = d.createElement('option');
        option.value = target.id;
        const label = target.current
          ? t('{label} (this session)', { label: target.label }) : target.label;
        option.textContent = target.host ? label + ' \u2014 ' + target.host : label;
        select.appendChild(option);
      }
    }
    $('remoteTransferSource')!.textContent = t(
      '{count} item(s) selected in the remote panel.', { count: names.length });
    $('remoteTransferDirectory')!.value = tab.remote_dir || '/';
    $('remoteTransferMask')!.value = curSettings().filemask || '';
    $('remoteTransferStatus')!.textContent = '';
    remoteTransferTargetChanged();
    openModal('remoteTransferModal');
  }

  async function runRemoteTransfer(moveItem: boolean): Promise<void> {
    const directory = $('remoteTransferDirectory')!.value.trim();
    if (!directory) {
      $('remoteTransferStatus')!.textContent = t('A destination directory is required.');
      return;
    }
    const payload: Record<string, unknown> = {
      tab: remoteTransferState.tab,
      names: remoteTransferState.names,
      target: $('remoteTransferTarget')!.value,
      directory,
      filemask: $('remoteTransferMask')!.value.trim(),
    };
    if (moveItem) payload.operation = 'move';
    type RemoteTransferApiResponse = {
      success?: boolean;
      error?: unknown;
      sftp_copy_risk?: boolean;
      directory_copy_risk?: boolean;
      cross_move_risk?: boolean;
      directory_move_risk?: boolean;
    };
    let result = await apiPost<RemoteTransferApiResponse>('/api/remote/transfer', payload);
    if (result.sftp_copy_risk && askConfirm(t('SFTP copies cannot pin the source. Concurrent changes or path substitutions may affect what is copied. Directory copies are not transactional and a partial remote tree may remain. Continue?'))) {
      payload.accept_sftp_copy_risk = true;
      result = await apiPost<RemoteTransferApiResponse>('/api/remote/transfer', payload);
    }
    if (result.directory_copy_risk && askConfirm(t('Directory copies are not snapshots: concurrent changes can affect the copied tree. Destination path changes may redirect writes, and interruptions may leave a partial remote tree. Continue?'))) {
      payload.accept_directory_copy_risk = true;
      result = await apiPost<RemoteTransferApiResponse>('/api/remote/transfer', payload);
    }
    if (result.cross_move_risk && askConfirm(t('Cross-server moves are not transactional. An interruption can leave a duplicate or partial destination, and source deletion may be unconfirmed. Destination changes are not locked. Continue?'))) {
      payload.accept_cross_move_risk = true;
      result = await apiPost<RemoteTransferApiResponse>('/api/remote/transfer', payload);
    }
    if (result.directory_move_risk && askConfirm(t("The server's directory ETag may not cover all children. Files added or changed concurrently may be moved too. Continue?"))) {
      payload.accept_directory_move_risk = true;
      result = await apiPost<RemoteTransferApiResponse>('/api/remote/transfer', payload);
    }
    if (!result.success) {
      $('remoteTransferStatus')!.textContent = errorMessage(result.error,
        t(moveItem ? 'Cannot queue the move.' : 'Cannot queue the copy.'));
      return;
    }
    closeModal('remoteTransferModal');
    toast(t(moveItem ? 'The move is queued.' : 'The copy is queued.'));
    switchTab('queue');
    refreshQueue();
  }

  return {
    getPreferences: () => curPrefs(),
    getTransferSettings: () => curSettings(),
    preferencesToSettings,
    settingsToPreferences,
    fillPreferencesForm,
    loadTransferSettings,
    persistTransferSettings,
    transferPresetPermissionsChanged,
    clearTransferPresetRuleFields,
    fillPresetRulesFromActiveTab,
    applyMatchedTransferPreset,
    loadTransferPresets,
    selectTransferPreset,
    saveCurrentTransferPreset,
    deleteSelectedTransferPreset,
    openTransferSettings,
    resumeSupportChanged,
    saveTransferSettings,
    resetTransferSettings,
    transferOptions,
    prefResumeSupportChanged,
    refreshXmlLogViewer,
    openXmlLogViewer,
    clearXmlLogFile,
    onPrefInstallScriptInput,
    loadPrefInstallScriptTarget,
    savePrefInstallScript,
    resetPrefInstallScript,
    switchPrefTab,
    openPreferences,
    savePreferences,
    resetPreferences,
    openCleanup,
    toggleCleanupAll,
    runCleanup,
    openRemoteTransfer,
    remoteTransferTargetChanged,
    runRemoteTransfer,
  };
}

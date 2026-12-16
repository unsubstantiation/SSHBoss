/**
 * Item properties dialog (permissions matrix, recursive chmod, modification
 * timestamp editor, directory size calculator), server-side duplicate/copy/link,
 * SSH copy-id, single-panel explorer layout, and OS file-manager upload handoff.
 *
 * Extracted from inline `<script>` in `ui/web/index.html` into the typed
 * TypeScript bundle (`SSHBossCore`).
 */

import { hostDocument, hostWindow } from '../platform/host-deps.js';
import { nativeInvoker } from '../transport/index.js';
import { escapeHtml } from '../platform/html.js';

export interface PropertiesDomElement {
  value: string;
  checked: boolean;
  disabled: boolean;
  textContent: string | null;
  innerHTML: string;
  style: { display: string };
  classList: {
    toggle(name: string, force?: boolean): boolean;
    contains(name: string): boolean;
  };
  appendChild(child: Node): Node;
}

export interface PaneListingEntry {
  name: string;
  path?: string;
  size?: number;
  is_dir?: boolean;
  is_symlink?: boolean;
  is_link?: boolean;
  broken_link?: boolean;
  is_broken?: boolean;
  link_target?: string | null;
  permissions?: string;
  mode?: number;
  mtime?: number;
  date?: string;
  owner?: string;
  group?: string;
  error?: string;
}

export interface PropertiesActiveTab {
  id: number | string;
  connected?: boolean;
  is_local?: boolean;
  protocol?: string;
}

export interface PropertiesAndRemoteOpsDeps {
  $(id: string): PropertiesDomElement | null;
  t(key: string, params?: Record<string, unknown>): string;
  tn(singular: string, plural: string, count: number): string;
  getLanguageTag(): string;
  sideLabel(side: string): string;
  state: {
    focusPane: string;
    activeTab: number | string | null;
    explorer?: boolean;
    local: { path: string; entries: PaneListingEntry[] };
    remote: { path: string; entries?: PaneListingEntry[] };
  };
  tabId(): number | string | null;
  activeTab(): PropertiesActiveTab | null | undefined;
  selectedNames(side: string): string[];
  hostCaps(): { shareIntents?: boolean } | null | undefined;
  safGap(action: string, path: string): string | null;
  isSymlinkEntry(entry: PaneListingEntry): boolean;
  isBrokenEntry(entry: PaneListingEntry): boolean;
  formatBytes(bytes: number): string;
  formatEntryDate(entry: PaneListingEntry): string;
  openModal(id: string): void;
  closeModal(id: string): void;
  toast(message: string, isError?: boolean): void;
  errorMessage(err: unknown, fallback: string): string;
  addClientLog(text: string, kind?: string): void;
  switchTab(name: string): void;
  refreshQueue(): unknown;
  refreshPanes(side: string): Promise<unknown>;
  apiGet<T = Record<string, unknown>>(path: string): Promise<T>;
  apiPost<T = Record<string, unknown>>(path: string, body?: Record<string, unknown>): Promise<T>;
  doc?: Document;
  win?: unknown;
}

export function createPropertiesAndRemoteOpsController(deps: PropertiesAndRemoteOpsDeps) {
  const {
    $, t, tn, getLanguageTag, sideLabel, state, tabId, activeTab,
    selectedNames, hostCaps, safGap, isSymlinkEntry, isBrokenEntry,
    formatBytes, formatEntryDate, openModal, closeModal,
    toast, errorMessage, addClientLog, switchTab, refreshQueue,
    refreshPanes, apiGet, apiPost,
  } = deps;
  const getDoc = (): Document => hostDocument(deps.doc);
  const getWin = (): unknown => hostWindow<unknown>(deps.win);

  function propertyRow(label: string, value: unknown): HTMLTableRowElement {
    const d = getDoc();
    const row = d.createElement('tr');
    const head = d.createElement('th');
    head.textContent = label;
    const cell = d.createElement('td');
    if (value && typeof value === 'object' && 'nodeType' in (value as Node)) {
      cell.appendChild(value as Node);
    } else {
      cell.textContent = value === null || value === undefined || value === ''
        ? '\u2013' : String(value);
    }
    row.appendChild(head);
    row.appendChild(cell);
    return row;
  }

  function propertyTable(rows: Array<[string, unknown]>): HTMLTableElement {
    const table = getDoc().createElement('table');
    table.className = 'properties-table';
    for (const [label, value] of rows) table.appendChild(propertyRow(label, value));
    return table;
  }

  function parsePermissionsBits(entryOrRow: PaneListingEntry | null | undefined): number | null {
    if (!entryOrRow) return null;
    if (typeof entryOrRow.mode === 'number' && entryOrRow.mode > 0) {
      return entryOrRow.mode & 0o7777;
    }
    const p = String(entryOrRow.permissions || '').trim();
    if (/^[0-7]{3,4}$/.test(p)) return parseInt(p, 8) & 0o7777;
    const perm = p.length === 10 ? p.slice(1) : (p.length === 9 ? p : '');
    if (perm.length !== 9) return null;
    let bits = 0;
    if (perm[0] === 'r') bits |= 0o400;
    if (perm[1] === 'w') bits |= 0o200;
    if (perm[2] === 'x' || perm[2] === 's') bits |= 0o100;
    if (perm[2] === 's' || perm[2] === 'S') bits |= 0o4000;
    if (perm[3] === 'r') bits |= 0o040;
    if (perm[4] === 'w') bits |= 0o020;
    if (perm[5] === 'x' || perm[5] === 's') bits |= 0o010;
    if (perm[5] === 's' || perm[5] === 'S') bits |= 0o2000;
    if (perm[6] === 'r') bits |= 0o004;
    if (perm[7] === 'w') bits |= 0o002;
    if (perm[8] === 'x' || perm[8] === 't') bits |= 0o001;
    if (perm[8] === 't' || perm[8] === 'T') bits |= 0o1000;
    return bits;
  }

  function createDirSizeCell(side: string, name: string, bytesCellId: string | null): HTMLSpanElement {
    const d = getDoc();
    const wrap = d.createElement('span');
    wrap.className = 'prop-size-cell';
    const text = d.createElement('span');
    text.className = 'prop-size-text';
    text.textContent = '\u2013';
    const btn = d.createElement('button');
    btn.type = 'button';
    btn.className = 'btn tiny prop-calc-size-btn';
    btn.textContent = t('Calculate size');
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      text.textContent = t('Calculating\u2026');
      const tab = activeTab();
      type DirSizeProp = {
        error?: string;
        total_size?: number;
        file_count?: number;
        dir_count?: number;
        truncated?: boolean;
      };
      const res = side === 'local'
        ? await apiPost<{ success?: boolean; error?: unknown; properties?: DirSizeProp[] }>(
          '/api/local/properties',
          { tab: tabId(), local_dir: state.local.path, names: [name], calculate_size: true },
        )
        : await apiPost<{ success?: boolean; error?: unknown; properties?: DirSizeProp[] }>(
          '/api/remote/properties',
          { tab: tab ? tab.id : tabId(), names: [name], calculate_size: true },
        );
      btn.disabled = false;
      const item = res && res.success && Array.isArray(res.properties) ? res.properties[0] : null;
      if (!item || item.error || item.total_size === undefined) {
        text.textContent = '\u2013';
        toast(errorMessage((item && item.error) || (res && res.error), t('Cannot calculate directory size.')), true);
        return;
      }
      const summary = t('{size} ({files} files, {dirs} folders)', {
        size: formatBytes(item.total_size || 0),
        files: item.file_count || 0,
        dirs: item.dir_count || 0,
      });
      text.textContent = item.truncated ? summary + ' ' + t('(partial)') : summary;
      if (bytesCellId && $(bytesCellId)) {
        $(bytesCellId)!.textContent = String(item.total_size || 0);
      }
    });
    wrap.appendChild(text);
    wrap.appendChild(btn);
    return wrap;
  }

  function appendRightsEditor(
    body: PropertiesDomElement,
    side: string,
    names: string[],
    hasDirectory: boolean,
    initialBits: number | null,
  ): void {
    const d = getDoc();
    const hint = d.createElement('div');
    hint.className = 'hint';
    hint.textContent = t('Use the permission checkboxes or type an octal (e.g. 644, 4755) or symbolic mode (e.g. u=rw,go=r).');

    const input = d.createElement('input');
    input.type = 'text';
    input.id = 'propertiesMode';
    input.className = 'input-field';
    input.placeholder = t('e.g. 644 or u=rw,go=r');
    if (typeof initialBits === 'number') {
      input.value = (initialBits & 0o7000)
        ? initialBits.toString(8).padStart(4, '0')
        : initialBits.toString(8).padStart(3, '0');
    }

    const matrix = d.createElement('div');
    matrix.className = 'rights-matrix';
    matrix.id = 'propertiesRightsMatrix';
    const bitBoxes: Array<{ mask: number; box: HTMLInputElement }> = [];
    const groups: Array<[string, Array<[number, string, string]>]> = [
      [t('Owner'), [[0o400, t('Read'), 'ur'], [0o200, t('Write'), 'uw'], [0o100, t('Execute'), 'ux']]],
      [t('Group'), [[0o040, t('Read'), 'gr'], [0o020, t('Write'), 'gw'], [0o010, t('Execute'), 'gx']]],
      [t('Others'), [[0o004, t('Read'), 'or'], [0o002, t('Write'), 'ow'], [0o001, t('Execute'), 'ox']]],
      [t('Special'), [[0o4000, t('Set UID'), 'suid'], [0o2000, t('Set GID'), 'sgid'], [0o1000, t('Sticky'), 'sticky']]],
    ];
    const syncBoxesToInput = (): void => {
      let bits = 0;
      for (const entry of bitBoxes) {
        if (entry.box.checked) bits |= entry.mask;
      }
      input.value = (bits & 0o7000)
        ? bits.toString(8).padStart(4, '0')
        : bits.toString(8).padStart(3, '0');
    };
    const syncInputToBoxes = (): void => {
      const raw = input.value.trim();
      if (!/^[0-7]{3,4}$/.test(raw)) return;
      const bits = parseInt(raw, 8) & 0o7777;
      for (const entry of bitBoxes) {
        entry.box.checked = (bits & entry.mask) !== 0;
      }
    };
    for (const [roleTitle, defs] of groups) {
      const roleEl = d.createElement('span');
      roleEl.className = 'rights-matrix-role';
      roleEl.textContent = roleTitle;
      matrix.appendChild(roleEl);
      for (const [mask, labelText, idSuffix] of defs) {
        const lbl = d.createElement('label');
        const box = d.createElement('input');
        box.type = 'checkbox';
        box.id = 'propRight_' + idSuffix;
        box.dataset.mask = String(mask);
        if (typeof initialBits === 'number') {
          box.checked = (initialBits & mask) !== 0;
        }
        box.addEventListener('change', syncBoxesToInput);
        lbl.appendChild(box);
        lbl.appendChild(d.createTextNode(' ' + labelText));
        matrix.appendChild(lbl);
        bitBoxes.push({ mask, box });
      }
    }
    input.addEventListener('input', syncInputToBoxes);
    body.appendChild(matrix);

    if (hasDirectory) {
      const recRow = d.createElement('div');
      recRow.className = 'form-row';
      const recLabel = d.createElement('label');
      recLabel.className = 'checkbox-row';
      recLabel.style.flex = '1';
      const recBox = d.createElement('input');
      recBox.type = 'checkbox';
      recBox.id = 'propertiesRecursive';
      recLabel.appendChild(recBox);
      recLabel.appendChild(d.createTextNode(' ' + t('Apply permissions recursively to subdirectories')));
      recRow.appendChild(recLabel);
      body.appendChild(recRow);
    }

    const row = d.createElement('div');
    row.className = 'form-row';
    const label = d.createElement('label');
    label.textContent = t('Rights (octal or symbolic):');
    const button = d.createElement('button');
    button.className = 'btn';
    button.textContent = t('Change rights');
    button.addEventListener('click', () => { void applyPropertiesRights(side, names); });
    row.appendChild(label);
    row.appendChild(input);
    row.appendChild(button);
    body.appendChild(row);
    body.appendChild(hint);
  }

  function formatDatetimeLocalInput(epochSecs: number): string {
    if (typeof epochSecs !== 'number' || !Number.isFinite(epochSecs) || epochSecs <= 0) return '';
    const d = new Date(epochSecs * 1000);
    if (Number.isNaN(d.getTime())) return '';
    const pad = (n: number): string => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
      'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function entryMtimeSeconds(entry: PaneListingEntry | null | undefined): number | null {
    if (!entry) return null;
    if (typeof entry.mtime === 'number' && Number.isFinite(entry.mtime) && entry.mtime > 0) {
      return Math.floor(entry.mtime);
    }
    if (entry.date) {
      const parsed = Date.parse(String(entry.date));
      if (!Number.isNaN(parsed)) return Math.floor(parsed / 1000);
    }
    return null;
  }

  function appendMtimeEditor(
    body: PropertiesDomElement,
    side: string,
    names: string[],
    hasDirectory: boolean,
    initialMtimeSecs: number | null,
  ): void {
    const d = getDoc();
    const row = d.createElement('div');
    row.className = 'form-row';
    const label = d.createElement('label');
    label.setAttribute('for', 'propertiesMtimeInput');
    label.textContent = t('Modification time:');
    const speedRow = d.createElement('div');
    speedRow.className = 'speed-row';
    speedRow.style.flex = '1';
    const input = d.createElement('input');
    input.type = 'datetime-local';
    input.step = '1';
    input.id = 'propertiesMtimeInput';
    input.className = 'input-field';
    if (typeof initialMtimeSecs === 'number' && initialMtimeSecs > 0) {
      input.value = formatDatetimeLocalInput(initialMtimeSecs);
    }
    const nowBtn = d.createElement('button');
    nowBtn.type = 'button';
    nowBtn.className = 'btn btn-small';
    nowBtn.id = 'propertiesMtimeNowBtn';
    nowBtn.textContent = t('Now');
    nowBtn.addEventListener('click', () => {
      input.value = formatDatetimeLocalInput(Math.floor(Date.now() / 1000));
    });
    const applyBtn = d.createElement('button');
    applyBtn.type = 'button';
    applyBtn.className = 'btn';
    applyBtn.id = 'propertiesApplyMtimeBtn';
    applyBtn.textContent = t('Apply timestamp');
    applyBtn.addEventListener('click', () => { void applyPropertiesMtime(side, names); });
    speedRow.appendChild(input);
    speedRow.appendChild(nowBtn);
    speedRow.appendChild(applyBtn);
    row.appendChild(label);
    row.appendChild(speedRow);

    if (hasDirectory) {
      const recRow = d.createElement('div');
      recRow.className = 'form-row';
      const recLabel = d.createElement('label');
      recLabel.className = 'checkbox-row';
      recLabel.style.flex = '1';
      const recBox = d.createElement('input');
      recBox.type = 'checkbox';
      recBox.id = 'propertiesMtimeRecursive';
      recLabel.appendChild(recBox);
      recLabel.appendChild(d.createTextNode(' ' + t('Apply timestamp recursively to subdirectories')));
      recRow.appendChild(recLabel);
      body.appendChild(recRow);
    }
    body.appendChild(row);
  }

  async function applyPropertiesMtime(side: string, names: string[]): Promise<void> {
    const raw = ($('propertiesMtimeInput') ? $('propertiesMtimeInput')!.value : '').trim();
    if (!raw) { toast(t('Enter a modification timestamp first.'), true); return; }
    let mtime: number | null = null;
    if (/^-?\d+$/.test(raw)) {
      mtime = parseInt(raw, 10);
    } else {
      const parsedMs = new Date(raw).getTime();
      if (!Number.isNaN(parsedMs)) mtime = Math.floor(parsedMs / 1000);
    }
    if (mtime === null || !Number.isFinite(mtime)) {
      toast(t('Invalid modification timestamp.'), true);
      return;
    }
    const tab = activeTab();
    if (side === 'remote' && (!tab || !tab.connected)) { toast(t('Not connected.'), true); return; }
    const recursive = Boolean($('propertiesMtimeRecursive') && $('propertiesMtimeRecursive')!.checked);
    const payload: Record<string, unknown> = side === 'local'
      ? { tab: tabId(), local_dir: state.local.path, names, mtime }
      : { tab: tab!.id, names, mtime };
    if (recursive) payload.recursive = true;
    const endpoint = side === 'local' ? '/api/local/touch' : '/api/remote/touch';
    const result = await apiPost<{ success?: boolean; error?: unknown }>(endpoint, payload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot change the modification timestamp.')), true);
      return;
    }
    toast(t('Updated the modification timestamp.'));
    await refreshPanes(side);
  }

  async function applyPropertiesRights(side: string, names: string[]): Promise<void> {
    const mode = $('propertiesMode')!.value.trim();
    if (!mode) { toast(t('Type the rights to apply.'), true); return; }
    const tab = activeTab();
    if (side === 'remote' && (!tab || !tab.connected)) { toast(t('Not connected.'), true); return; }
    const recursive = !!($('propertiesRecursive') && $('propertiesRecursive')!.checked);
    let failures = 0;
    for (const name of names) {
      const payload: Record<string, unknown> = side === 'local'
        ? { tab: tabId(), name, permissions: mode }
        : { tab: tab!.id, names: [name], mode };
      if (recursive) payload.recursive = true;
      const result = side === 'local'
        ? await apiPost<{ success?: boolean; error?: unknown }>('/api/local/chmod', payload)
        : await apiPost<{ success?: boolean; error?: unknown }>('/api/remote/rights', payload);
      if (!result.success) {
        failures += 1;
        toast(errorMessage(result.error, t('Cannot change the permissions.')), true);
      }
    }
    if (!failures) toast(t('Changed the rights.'));
    await refreshPanes(side);
  }

  async function openProperties(): Promise<void> {
    const d = getDoc();
    const side = state.focusPane;
    const names = selectedNames(side);
    const body = $('propertiesBody')!;
    body.innerHTML = '';
    if (!names.length) {
      toast(t('Select an item in the {side} panel first.',
        { side: sideLabel(side) }), true);
      return;
    }
    $('propertiesTitle')!.textContent = names.length === 1
      ? t('Properties of {name}', { name: names[0] })
      : t('Properties of {count} items', { count: names.length });
    if (side === 'local') {
      let hasDirectory = false;
      let initialBits: number | null = null;
      let initialMtimeSecs: number | null = null;
      for (const name of names) {
        const entry = state.local.entries.find(item => item.name === name);
        if (!entry) continue;
        const localLink = isSymlinkEntry(entry);
        const localBroken = isBrokenEntry(entry);
        if (entry.is_dir && !localLink) hasDirectory = true;
        if (names.length === 1) {
          initialBits = parsePermissionsBits(entry);
          initialMtimeSecs = entryMtimeSeconds(entry);
        }
        const ownerGroup = entry.owner && entry.group && entry.owner !== entry.group
          ? entry.owner + ':' + entry.group
          : (entry.owner || '');
        const sizeCell = (entry.is_dir && !localLink)
          ? createDirSizeCell('local', entry.name, null)
          : (entry.is_dir ? '' : formatBytes(entry.size || 0));
        body.appendChild(propertyTable([
          [t('Name'), entry.name],
          [t('Type'), localLink ? t('Symbolic link') :
            (entry.is_dir ? t('Directory') : t('File'))],
          [t('Size'), sizeCell],
          [t('Permissions'), entry.permissions],
          [t('Modified'), formatEntryDate(entry)],
          [t('Owner'), ownerGroup],
          [t('Link target'), entry.link_target || (localLink ? '' : null)],
        ]));
        if (localBroken) {
          const warning = d.createElement('div');
          warning.className = 'hint';
          warning.textContent = t('The file this link points at does not exist.');
          body.appendChild(warning);
        }
      }
      const rightsGap = safGap('permissions', state.local.path);
      if (rightsGap) {
        const note = d.createElement('div');
        note.className = 'hint';
        note.textContent = rightsGap;
        body.appendChild(note);
      } else {
        appendRightsEditor(body, 'local', names, hasDirectory, initialBits);
        appendMtimeEditor(body, 'local', names, hasDirectory, initialMtimeSecs);
      }
      openModal('propertiesModal');
      return;
    }
    const tab = activeTab();
    if (!tab || !tab.connected) { toast(t('Not connected.'), true); return; }
    const result = await apiPost<{ success?: boolean; error?: unknown; properties?: PaneListingEntry[] }>(
      '/api/remote/properties',
      { tab: tab.id, names },
    );
    if (!result.success) {
      toast(errorMessage(result.error,
        t('The server did not report the attributes.')), true);
      return;
    }
    let hasDirectory = false;
    let initialBits: number | null = null;
    let initialMtimeSecs: number | null = null;
    const rows = result.properties || [];
    for (let idx = 0; idx < rows.length; idx++) {
      const row = rows[idx];
      if (!row) continue;
      if (row.error) {
        body.appendChild(propertyTable([[t('Name'), row.name], [t('Error'), row.error]]));
        continue;
      }
      const remoteLink = isSymlinkEntry(row);
      const remoteBroken = isBrokenEntry(row);
      if (row.is_dir && !remoteLink) hasDirectory = true;
      if (rows.length === 1) {
        initialBits = parsePermissionsBits(row);
        initialMtimeSecs = entryMtimeSeconds(row);
      }
      const bytesSpanId = (row.is_dir && !remoteLink) ? ('propBytes_' + idx) : null;
      let bytesCell: unknown = row.is_dir ? '' : row.size;
      if (bytesSpanId) {
        const bytesSpan = d.createElement('span');
        bytesSpan.id = bytesSpanId;
        bytesSpan.textContent = '\u2013';
        bytesCell = bytesSpan;
      }
      const sizeCell = (row.is_dir && !remoteLink)
        ? createDirSizeCell('remote', row.name, bytesSpanId)
        : (row.is_dir ? '' : formatBytes(row.size || 0));
      body.appendChild(propertyTable([
        [t('Name'), row.name],
        [t('Path on the server'), row.path],
        [t('Type'), remoteLink ? t('Symbolic link') :
          (row.is_dir ? t('Directory') : t('File'))],
        [t('Size'), sizeCell],
        [t('Size in bytes'), bytesCell],
        [t('Permissions'), row.permissions],
        [t('Mode'), row.mode ? row.mode.toString(8) : ''],
        [t('Owner'), row.owner],
        [t('Group'), row.group],
        [t('Modified'), row.mtime
          ? new Date(row.mtime * 1000).toLocaleString(getLanguageTag()) : ''],
        [t('Link target'), row.link_target || (remoteLink ? '' : null)],
      ]));
      if (remoteBroken) {
        const warning = d.createElement('div');
        warning.className = 'hint';
        warning.textContent = t('The file this link points at does not exist.');
        body.appendChild(warning);
      }
    }
    const otherGap = tab.is_local ? safGap('permissions', state.remote.path) : null;
    if (otherGap) {
      const otherNote = d.createElement('div');
      otherNote.className = 'hint';
      otherNote.textContent = otherGap;
      body.appendChild(otherNote);
    } else {
      appendRightsEditor(body, 'remote', names, hasDirectory, initialBits);
      if (tab.protocol !== 's3') {
        appendMtimeEditor(body, 'remote', names, hasDirectory, initialMtimeSecs);
      }
    }
    openModal('propertiesModal');
  }

  async function promptRemoteCopy(): Promise<void> {
    const tab = activeTab();
    if (!tab || !tab.connected) { toast(t('Not connected.'), true); return; }
    const names = selectedNames('remote');
    if (names.length !== 1) {
      toast(t('Select exactly one item in the {side} panel.',
        { side: t('Remote') }), true);
      return;
    }
    const destination = prompt(t('Copy "{source}" on the server to:',
      { source: names[0] }), names[0] + '.copy');
    if (!destination) return;
    const result = await apiPost<{ success?: boolean; error?: unknown }>('/api/remote/copy', {
      tab: tab.id, source: names[0], destination: destination.trim(),
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot copy on the server.')), true);
      return;
    }
    toast(t('Copied on the server.'));
    await refreshPanes('remote');
  }

  async function promptDuplicate(side?: string): Promise<void> {
    const target = side || state.focusPane;
    const tab = activeTab();
    if (target === 'remote') {
      if (!tab || !tab.connected) { toast(t('Not connected.'), true); return; }
      if (!tab.is_local) {
        await promptRemoteCopy();
        return;
      }
    }
    const names = selectedNames(target);
    if (names.length !== 1) {
      toast(t('Select exactly one item in the {side} panel.', { side: sideLabel(target) }), true);
      return;
    }
    const destination = prompt(t('Duplicate "{source}" as:', { source: names[0] }), names[0] + '.copy');
    if (!destination || !destination.trim()) return;
    const endpoint = target === 'local' ? '/api/local/copy' : '/api/remote/copy';
    const payload = target === 'local'
      ? { tab: tabId(), local_dir: state.local.path, source: names[0], destination: destination.trim() }
      : { tab: tab!.id, source: names[0], destination: destination.trim() };
    const result = await apiPost<{ success?: boolean; error?: unknown }>(endpoint, payload);
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot duplicate the file.')), true);
      return;
    }
    toast(t('Duplicated "{name}".', { name: names[0] }));
    await refreshPanes(target);
  }

  async function promptLink(side?: string): Promise<void> {
    const target = side || state.focusPane;
    const tab = activeTab();
    if (target === 'remote' && (!tab || !tab.connected)) { toast(t('Not connected.'), true); return; }
    const names = selectedNames(target);
    if (names.length !== 1) {
      toast(t('Select exactly one item in the {side} panel.',
        { side: sideLabel(target) }), true);
      return;
    }
    const linkPath = target === 'local' ? state.local.path :
      (tab && tab.is_local ? state.remote.path : null);
    const linkGap = linkPath === null ? null : safGap('symlink', linkPath);
    if (linkGap) { toast(linkGap, true); return; }
    const linkName = prompt(t('Name of the symbolic link to "{target}":',
      { target: names[0] }), names[0] + '.lnk');
    if (!linkName) return;
    const endpoint = target === 'local' ? '/api/local/link' : '/api/remote/link';
    const result = await apiPost<{ success?: boolean; error?: unknown }>(endpoint, {
      tab: tabId(), target: names[0], name: linkName.trim(),
    });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot create the symbolic link.')), true);
      return;
    }
    toast(t('Created the symbolic link.'));
    await refreshPanes(target);
  }

  async function promptCopyId(): Promise<void> {
    const tab = activeTab();
    if (!tab || !tab.connected) { toast(t('Not connected.'), true); return; }
    const keyfile = prompt(t('Public key file to upload to the server (blank for the key this session uses):'), '');
    if (keyfile === null) return;
    if (!confirm(t('Add this public key to the server, so it accepts your key from now on?'))) return;
    const result = await apiPost<{ success?: boolean; error?: unknown; output?: string }>(
      '/api/session/copyid',
      { tab: tab.id, keyfile: keyfile.trim() },
    );
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot upload the public key.')), true);
      return;
    }
    toast(t('The public key was uploaded.'));
    if (result.output) addClientLog(result.output, 'cmd');
  }

  function applyExplorerMode(): void {
    const d = getDoc();
    const main = d.querySelector('.commander-main');
    if (main) main.classList.toggle('explorer-mode', !!state.explorer);
    const explorerBtn = $('explorerModeBtn');
    if (explorerBtn) explorerBtn.classList.toggle('active', !!state.explorer);
    for (const side of ['local', 'remote']) {
      const pane = $(side + 'Pane');
      if (!pane) continue;
      const hidden = !!state.explorer && side !== state.focusPane;
      pane.style.display = hidden ? 'none' : '';
    }
  }

  function toggleExplorerMode(): void {
    state.explorer = !state.explorer;
    try { localStorage.setItem('sshboss-explorer', state.explorer ? '1' : '0'); }
    catch { /* the choice still holds for this run */ }
    applyExplorerMode();
    toast(state.explorer
      ? t('Single-panel view: the panel in focus fills the window.')
      : t('Two-panel view.'));
  }

  interface ShellOfferItem {
    id: string;
    items?: Array<{ name?: string; is_dir?: boolean }>;
    files?: Array<{ name?: string; is_dir?: boolean }>;
  }

  let handlingShare = false;
  let shellOffer: ShellOfferItem | null = null;
  const shellOfferedOnTab: Record<string, number | string | null> = {};
  let shellPendingError = false;

  async function queueSharedFiles(item: ShellOfferItem): Promise<boolean> {
    const caps = hostCaps();
    if (!item || !item.id) return false;
    if (caps && !caps.shareIntents) return false;
    if (!nativeInvoker(getWin())) return false;
    const tab = activeTab();
    if (!tab || tab.is_local || !tab.connected) return false;
    handlingShare = true;
    try {
      const result = await apiPost<{
        success?: boolean;
        queued?: unknown[];
        missing?: string[];
        refused?: Array<{ name: string; error: string }>;
      }>('/api/shell/consume', { id: item.id, tab: tab.id });
      if (!result || !result.success) return false;
      shellOfferedOnTab[item.id] = state.activeTab;
      const queued = (result.queued || []).length;
      const refused = (result.missing || []).length + (result.refused || []).length;
      if (queued) {
        toast(tn('{count} shared file queued for upload.',
          '{count} shared files queued for upload.', queued));
        switchTab('queue');
        refreshQueue();
      }
      if (refused) {
        const reasons = (result.refused || []).map(entry => entry.name + ': ' + entry.error);
        if (reasons.length) toast(t('These files could not be queued: {reasons}', { reasons: reasons.join('; ') }), true);
        if ((result.missing || []).length) {
          toast(t('Some files are no longer there: {names}', { names: (result.missing || []).join(', ') }), true);
        }
      }
      return true;
    } finally {
      handlingShare = false;
    }
  }

  async function checkShellPending(): Promise<void> {
    if (handlingShare) return;
    if ($('shellUploadModal')!.classList.contains('open')) return;
    const data = await apiGet<{ success?: boolean; error?: unknown; pending?: ShellOfferItem[] }>('/api/shell/pending');
    if (!data || !data.success) {
      if (!shellPendingError) toast(errorMessage(data && data.error, t('Cannot queue the transfer.')), true);
      shellPendingError = true;
      return;
    }
    shellPendingError = false;
    const pending = data.pending || [];
    for (const item of pending) {
      if (shellOfferedOnTab[item.id] === state.activeTab) continue;
      if (await queueSharedFiles(item)) return;
      shellOffer = item;
      shellOfferedOnTab[item.id] = state.activeTab;
      const offeredFiles = Array.isArray(item.items) ? item.items :
        (Array.isArray(item.files) ? item.files : []);
      $('shellUploadList')!.innerHTML = offeredFiles
        .filter(file => file && typeof file === 'object')
        .map(file => '<div class="site-list-item">' +
          escapeHtml(String(file.name || '') + (file.is_dir ? '/' : '')) + '</div>')
        .join('');
      $('shellUploadButton')!.textContent =
        t('Upload to {dir}', { dir: state.remote.path || '/' });
      openModal('shellUploadModal');
      return;
    }
  }

  async function shellUploadConfirm(): Promise<void> {
    if (!shellOffer) return;
    const tab = activeTab();
    if (!tab || tab.is_local || !tab.connected) {
      toast(t('Not connected.'), true);
      return;
    }
    const offer = shellOffer;
    const result = await apiPost<{
      success?: boolean;
      error?: unknown;
      queued?: unknown[];
      missing?: string[];
      refused?: Array<{ name: string; error: string }>;
    }>('/api/shell/consume', { id: offer.id, tab: tab.id });
    if (!result.success) {
      toast(errorMessage(result.error, t('Cannot queue the transfer.')), true);
      return;
    }
    shellOffer = null;
    closeModal('shellUploadModal');
    if (result.queued && result.queued.length) {
      toast(tn('{count} transfer queued.', '{count} transfers queued.',
        result.queued.length));
      switchTab('queue');
      refreshQueue();
    }
    if (result.missing && result.missing.length) {
      toast(t('Some files are no longer there: {names}',
        { names: result.missing.join(', ') }), true);
    }
    if (result.refused && result.refused.length) {
      toast(t('These files could not be queued: {reasons}', {
        reasons: result.refused.map(item => item.name + ': ' + item.error).join('; '),
      }), true);
    }
    void checkShellPending();
  }

  async function shellUploadDismiss(): Promise<void> {
    if (!shellOffer) return;
    const offer = shellOffer;
    shellOffer = null;
    closeModal('shellUploadModal');
    await apiPost('/api/shell/dismiss', { id: offer.id });
    void checkShellPending();
  }

  return {
    propertyRow,
    propertyTable,
    parsePermissionsBits,
    appendRightsEditor,
    formatDatetimeLocalInput,
    entryMtimeSeconds,
    appendMtimeEditor,
    applyPropertiesMtime,
    applyPropertiesRights,
    openProperties,
    promptDuplicate,
    promptRemoteCopy,
    promptLink,
    promptCopyId,
    toggleExplorerMode,
    applyExplorerMode,
    checkShellPending,
    queueSharedFiles,
    shellUploadConfirm,
    shellUploadDismiss,
  };
}

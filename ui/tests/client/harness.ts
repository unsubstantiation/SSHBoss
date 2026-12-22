/* Smoke test for the SSHBoss Commander web client: boots the real page in
 * jsdom with a stubbed backend and checks that the UI renders and reacts. */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TextEncoder } from 'node:util';
import { JSDOM } from 'jsdom';
import type { HostCapabilitiesResponse, HostPlatform } from '#core';
import { fakeContext } from '../support/page.ts';
import type { PageWindow } from '../support/page.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/* Usage: node --test tests/ClientTest.test.ts
 *
 * Needs jsdom:  npm install jsdom   (in any directory on NODE_PATH or above
 * the page). The backend is stubbed, so no SSHBoss build is required. */

/** What the page sent. `body` is JSON text, absent when the page sent none. */
export interface StubRequest {
  method: string;
  body?: string;
}

/**
 * A recorded request. Suites read `body` only where the page must send one.
 * `url` is absent when a suite records a call from its own `invoke` stub.
 */
export interface StubCall {
  path: string;
  url?: string;
  options: Required<StubRequest>;
}

/** Decoded JSON: the page's requests and the stubbed service's answers. */
export type JsonBody = Record<string, any>;

interface StubEntry {
  name: string;
  is_dir?: boolean;
  is_symlink?: boolean;
  permissions?: string;
  size?: number;
  mtime?: number;
}

/** The arguments the page hands to Tauri's `invoke`. */
export type InvokeArgs = Record<string, any>;

export type ClientHarness = ReturnType<typeof createClientHarness>;

export function createClientHarness(pageArg?: string) {
const PAGE = pageArg || path.join(__dirname, '..', '..', 'dist', 'index.html');
  const html = fs.readFileSync(PAGE, 'utf8');
  const themeCss = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'theme.css'), 'utf8');
  const iconSvg = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'icon.svg'), 'utf8');

const LOCAL_ENTRIES = [
  { name: 'a.txt', size: 9, is_dir: false, date: 'Oct 13 07:07', permissions: '-rw-r--r--' },
  { name: 'sub', size: 0, is_dir: true, date: 'Oct 13 07:08', permissions: 'drwxr-xr-x' },
  { name: 'big.bin', size: 1048576, is_dir: false, date: 'Oct 13 07:09', permissions: '-rw-r--r--' }
];
const REMOTE_ENTRIES = [
  { name: 'keep.txt', size: 22, is_dir: false, date: 'Oct 13 07:07', permissions: '-rw-r--r--' },
  { name: 'testdir', size: 60, is_dir: true, date: 'Oct 13 07:08', permissions: 'drwxr-xr-x' }
];
const HOST_CAPABILITY_PROFILES: Record<string, HostCapabilitiesResponse> = JSON.parse(fs.readFileSync(
  path.join(__dirname, '..', '..', '..', 'fixtures', 'api', 'host-capabilities-contract.json'), 'utf8'
)).profiles;

const responses: JsonBody = {
  '/api/host/capabilities': HOST_CAPABILITY_PROFILES.linux,
  '/api/vault/status': { success: true, vault: 'unlocked' },
  '/api/vault/keys': { success: true, keys: [
    { reference: 'vaultkey://0123456789abcdef0123456789abcdef', label: 'work-laptop-key' }
  ] },
  '/api/vault/keys/import': { success: true,
    reference: 'vaultkey://fedcba9876543210fedcba9876543210', label: 'id_ed25519' },
  '/api/monitor/hosts': { success: true, max_hosts: 32, default_interval: 5, default_timeout: 10,
    tabs: [{ tab: 1, name: 'local test', host: '127.0.0.1', port: 2222, protocol: 'sftp', site: null, key: 'ssh:127.0.0.1:2222' }], sites: [] },
  '/api/monitor/settings': { success: true, document: { version: 1, settings: { interval_secs: 5,
    connect_timeout_secs: 10, poll_timeout_secs: 10, outage_threshold: 3, notify_on_outage: true,
    beep_on_outage: false, beep_cooldown_secs: 10 }, hosts: {} } },
  '/api/monitor/sample': { success: true, samples: [{ tab: 1, key: 'ssh:127.0.0.1:2222', name: 'local test', host: '127.0.0.1', port: 2222,
    protocol: 'sftp', status: 'ok', sampled_at: Date.now(), latency_ms: 5, error: '', consecutive_failures: 0,
    outage_since_ms: null, outage: false, outage_started: false, recovered: false, snapshot: {
      hostname: 'worker', primary_ip: '127.0.0.1', uptime_seconds: 10, load_average: [0.1],
      cpu: { model: 'Test CPU', logical_count: 1, percent: 25, cores: [] }, memory: null,
      swap: { total_bytes: 1000, used_bytes: 250, free_bytes: 750, percent: 25 },
      network: { rx_bytes_total: 1000, tx_bytes_total: 2000, rx_bytes_per_sec: 125000, tx_bytes_per_sec: 250000, rx_rate_text: '1.00 Mbps', tx_rate_text: '2.00 Mbps' },
      disks: [], gpus: [], cuda_version: '', custom: [], warnings: [] } }] },
  '/api/session/terminal': { success: true, terminal: 77, cols: 80, rows: 24 },
  '/api/terminal/output': { success: true, data: '', offset: 0, alive: true },
  '/api/terminal/close': { success: true },
  '/api/status': {
    tabs: [{
      id: 1, name: 'local test', connected: true,
      session: { protocol: 'sftp', host: '127.0.0.1', port: 2222, username: 'user', hostkey: '*' },
      remote_dir: '/tmp/slowremote', local_dir: '/tmp/slowlocal',
      observed_hostkey: 'ssh-ed25519 255 SHA256:abc', error: ''
    }],
    active_tab: 1, paused: false, binary: '/usr/bin/sshboss-gui',
    local_dir: '/tmp/slowlocal', remote_dir: '/tmp/slowremote',
    sessions_file: '/tmp/cfg/sessions.ini',
    protocol_default_ports: {
      sftp: 22, scp: 22, ssh: 22, ftp: 21, ftpes: 21, ftps: 990,
      dav: 80, davs: 443, webdav: 443, webdavs: 443, s3: 443, local: 0, rdp: 3389, x2go: 22,
    }
  },
  '/api/local/list': { success: true, path: '/tmp/slowlocal', entries: LOCAL_ENTRIES },
  '/api/remote/list': { success: true, path: '/tmp/slowremote', entries: REMOTE_ENTRIES },
  '/api/transfers': {
    transfers: [
      { id: 1, type: 'Download', status: 'Running', source: '/r/a.txt', destination: '/l/a.txt',
        bytes_done: 5, bytes_total: 10, percent: 50, detail: '' },
      { id: 2, type: 'Synchronize (both)', status: 'Failed', source: '/l', destination: '/r',
        bytes_done: 0, bytes_total: 0, percent: 0, detail: 'boom', error: 'connection lost' }
    ],
    paused: false
  },
  '/api/preferences': {
    success: true, file: '/tmp/cfg/preferences.json', defaults: {},
    preferences: { transfer: 'binary', filemask: '*.txt', speed: 0,
      resumesupport: '', resume: true, preserve_time: true, newer_only: false,
      append: false, no_permissions: false, priority: false,
      confirm_overwrite: true, confirm_delete: true }
  },
  '/api/cleanup': {
    success: true, any: true,
    locations: [
      { id: 'sessions', label: 'Stored sessions (sites, user names and host keys)',
        path: '/tmp/cfg/sessions.ini', kind: 'file', exists: true, bytes: 2048 },
      { id: 'bookmarks', label: 'Saved bookmarks',
        path: '/tmp/cfg/bookmarks.json', kind: 'file', exists: false, bytes: 0 }
    ]
  },
  '/api/remote/transfer/targets': {
    success: true,
    targets: [
      { id: 'tab:1', kind: 'tab', tab: 1, label: 'local test', host: '127.0.0.1',
        protocol: 'sftp', current: true, connected: true },
      { id: 'tab:2', kind: 'tab', tab: 2, label: 'mirror', host: 'mirror.test',
        protocol: 'sftp', current: false, connected: true }
    ]
  },
  '/api/logs': { logs: [{ time: '07:00', level: 'info', text: 'Connected' }] },
  '/api/sessions': {
    file: '/tmp/cfg/sessions.ini',
    sessions: [{ name: 'GUI/test', protocol: 'sftp', host: '127.0.0.1', port: 2222,
      username: 'user', keyfile: '/tmp/key', hostkey: '*', initial_dir: '/tmp/slowremote',
      local_dir: '/tmp/slowlocal', last_used: 1791876426 }]
  },
  '/api/remote/edit': { success: true, path: '/tmp/slowremote/keep.txt',
    content: 'keep\n', info: { size: 5, mtime: 1791875271, etag: '"editor-v1"', temp: '/tmp/x', path: '/tmp/slowremote/keep.txt' } },
  '/api/local/edit': { success: true, path: '/tmp/slowlocal/a.txt',
    content: 'local text\n', info: { size: 11, mtime: 1791875271, mtime_ns: 1791875271000000000 } },
  '/api/local/save': { success: true,
    info: { size: 12, mtime: 1791875272, mtime_ns: 1791875272000000000 } },
  '/api/transfer/move': { success: true },
  '/api/shell/pending': { success: true, pending: [] },
  '/api/shell/consume': { success: true, queued: ['a.txt', 'folder'],
    missing: [], refused: [], remote_dir: '/tmp/slowremote' },
  '/api/shell/dismiss': { success: true },
  '/api/sync/preview': { success: true, plan: {
    header: { local: '/tmp/slowlocal', remote: '/tmp/slowremote', mode: 'both', criteria: 'time', mask: '(none)' },
    items: [
      { action: 'download', path: 'keep.txt', reason: 'the remote file is newer' },
      { action: 'delete-remote', path: 'old.bak', reason: 'deleted locally' },
      { action: 'conflict', path: 'a.txt', reason: 'changed on both sides' },
      { action: 'unchanged', path: 'skip.log', reason: 'up to date' }
    ],
    summary: { download: 1, upload: 0, 'delete-local': 0, 'delete-remote': 1, conflict: 1, unchanged: 1 } } },
  '/api/remote/search': { success: true, matches: [
    { path: '/tmp/slowremote/keep.txt', name: 'keep.txt', is_dir: false, size: 22,
      date: 'Oct 13 07:07', permissions: '-rw-r--r--' }], truncated: false },
  '/api/workspaces': { success: true, file: '/tmp/cfg/workspaces.json',
    workspaces: [
      { name: 'stored', tab_count: 2, active: 1, tabs: [
        { name: 'one', kind: 'local', local_dir: '/tmp/slowlocal', remote_dir: '/tmp/slowremote' },
        { name: 'two', kind: 'sftp', site: 'GUI/test' }] }
    ] },
  '/api/command/exec': { success: true, exit_code: 0, stdout: '/tmp/slowremote\n', stderr: '' },
  '/api/bookmarks': { success: true, file: '/tmp/cfg/bookmarks.json', bookmarks: {
    local: [{ name: 'home', path: '/tmp/slowlocal' },
            { name: 'scratch', path: '/tmp' }],
    remote: [{ name: 'logs', path: '/var/log' }] } },
  '/api/bookmarks/save': { success: true, file: '/tmp/cfg/bookmarks.json' },
  '/api/bookmarks/delete': { success: true, file: '/tmp/cfg/bookmarks.json' },
  '/api/sessions/import': { success: true, sources: [{
    source: 'openssh', path: '/home/user/.ssh/config', exists: true,
    fingerprint: 'fixture-digest', error: '', skipped: [{ name: '*', reason: 'Only a Host line with one plain alias is imported.' }],
    entries: [
      { name: 'prod', host: 'prod.example.test', port: 2222, username: 'deploy',
        protocol: 'sftp', has_password: false, keyfile: '/home/user/.ssh/id_ed25519' },
      { name: 'staging', host: 'staging.example.test', port: 22, username: 'deploy',
        protocol: 'sftp', has_password: false, keyfile: '' }
    ] }] },
  /* A new site has no host key, so the backend asks instead of connecting. */
  '/api/tabs/open': {
    success: false,
    error: 'The host key is not cached; use -hostkey to accept it',
    challenge: { tab: 7, host: '127.0.0.1', port: 2222,
      fingerprint: 'ssh-ed25519 255 SHA256:2cxQVcO3EC5SbPVedJPA1XHIV2sEvZzPVTIiBgoZaxM' },
    tab: { id: 7, name: 'local test', connected: false, error: '' }
  },
  '/api/tabs/verify': { success: true, tab: {
    id: 7, name: 'local test', connected: true,
    session: { protocol: 'sftp', host: '127.0.0.1', port: 2222, username: 'user',
      hostkey: 'ssh-ed25519 255 SHA256:2cxQVcO3EC5SbPVedJPA1XHIV2sEvZzPVTIiBgoZaxM' },
    remote_dir: '/tmp/slowremote', local_dir: '/tmp/slowlocal',
    observed_hostkey: 'ssh-ed25519 255 SHA256:2cxQVcO3EC5SbPVedJPA1XHIV2sEvZzPVTIiBgoZaxM',
    error: '' } }
};

/* The persisted command templates the custom-commands dialog lists, saves
 * and runs. Both fetch stubs below answer it: the browsing tests replace
 * the first stub, and the dialog tests run after that replacement. */
function inspectCmdMock(cmd: string) {
  const text = String(cmd || '');
  const prompts: { label: string; defaultValue: string }[] = [];
  let needsSelection = text.includes('{file}') || text.includes('{files}') || text.includes('{stem}');
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '!') {
      const next = text[i + 1];
      if (next === '?') {
        const closeRel = text.slice(i + 2).indexOf('!');
        if (closeRel >= 0) {
          const inner = text.slice(i + 2, i + 2 + closeRel);
          const qPos = inner.indexOf('?');
          if (qPos >= 0) {
            prompts.push({ label: inner.slice(0, qPos), defaultValue: inner.slice(qPos + 1) });
          } else {
            prompts.push({ label: inner, defaultValue: '' });
          }
          i += 2 + closeRel;
          continue;
        }
        needsSelection = true;
      } else if (['!', '/', '@', '#', 'U', 'S'].includes(next)) {
        i += 1;
        continue;
      } else {
        needsSelection = true;
        if (next === '*' || next === '.') i += 1;
      }
    }
  }
  return { needs_selection: needsSelection, prompts };
}

function previewCmdMock(cmd: string, chosenNames: string[], promptValues: string[]) {
  const text = String(cmd || '');
  let out = '';
  let promptIdx = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '!' && text[i + 1] === '?') {
      const closeRel = text.slice(i + 2).indexOf('!');
      if (closeRel >= 0) {
        const val = promptIdx < promptValues.length ? promptValues[promptIdx] : '';
        promptIdx += 1;
        out += JSON.stringify(val);
        i += 2 + closeRel;
        continue;
      }
    }
    if (text[i] === '!' && text[i + 1] === '!') {
      out += '!!';
      i += 1;
      continue;
    }
    out += text[i];
  }
  if (chosenNames && chosenNames.length) {
    out = out.split('{file}').join(chosenNames.length === 1 ? chosenNames[0] : '\u2026');
  }
  return out;
}

function customCommandsBody(options?: StubRequest) {
  let request: JsonBody = {};
  try { request = JSON.parse((options && options.body) || '{}'); } catch (error) {}
  if (request.action === 'inspect') {
    const info = inspectCmdMock(request.command);
    return { success: true, needs_selection: info.needs_selection, prompts: info.prompts };
  }
  if (request.action === 'prepare') {
    const info = inspectCmdMock(request.command);
    const selected: string[] = Array.isArray(request.selected_names) ? request.selected_names.slice() : [];
    const entries: StubEntry[] = Array.isArray(request.entries) ? request.entries : [];
    let filesOnlyEmpty = false;
    let chosen: string[] = [];
    if (info.needs_selection) {
      if (request.apply_to_directories === false && selected.length) {
        chosen = selected.filter(name => {
          const ent = entries.find(e => e.name === name);
          const isSym = ent && (ent.is_symlink || String(ent.permissions || '').startsWith('l'));
          return !(ent && ent.is_dir && !isSym);
        });
        if (!chosen.length) filesOnlyEmpty = true;
      } else {
        chosen = selected;
      }
    }
    const pvals = Array.isArray(request.prompt_values) ? request.prompt_values : [];
    return {
      success: true,
      needs_selection: info.needs_selection,
      prompts: info.prompts,
      chosen_names: chosen,
      files_only_empty: filesOnlyEmpty,
      preview: previewCmdMock(request.command, chosen, pvals),
    };
  }
  const stored = [
    { name: 'Checksum', command: 'checksum sha-256 {file}', scope: 'remote' },
    { name: 'Local word count', command: 'wc {file}', scope: 'local' }
  ];
  if (request.action === 'save') {
    stored.push({ name: request.name, command: request.command, scope: request.scope });
    return { success: true, commands: stored };
  }
  if (request.action === 'run') {
    /* The backend answers with what each file's run printed, and only the
     * names it actually ran on; the page shows that verbatim. */
    return { success: true, scope: 'remote',
      results: (request.filenames || []).map((name: string) => ({
        file: name, command: 'checksum sha-256 ' + name, success: true,
        exit_code: 0, stdout: 'SHA-256 verified', stderr: '', error: ''
      })) };
  }
  return { success: true, commands: stored };
}

function preferencesBody(options: StubRequest) {
  const stored = responses['/api/preferences'].preferences;
  if ((options.method || 'GET').toUpperCase() !== 'POST') {
    return responses['/api/preferences'];
  }
  let request: JsonBody = {};
  try { request = JSON.parse(options.body || '{}'); } catch (error) {}
  const values = request.action === 'reset' ? stored
    : Object.assign({}, stored, request.preferences || {});
  return { success: true, file: '/tmp/cfg/preferences.json', preferences: values };
}

function cleanupBody(options: StubRequest) {
  if ((options.method || 'GET').toUpperCase() !== 'POST') {
    return responses['/api/cleanup'];
  }
  let request: JsonBody = {};
  try { request = JSON.parse(options.body || '{}'); } catch (error) {}
  const ids: string[] = request.ids || [];
  const stored: { id: string; exists: boolean }[] = responses['/api/cleanup'].locations;
  const locations = stored.map(item =>
    Object.assign({}, item, { exists: item.exists && ids.indexOf(item.id) < 0 }));
  return { success: true, removed: ids.map(id => ({ id: id, removed: true, error: '' })),
    locations: locations, any: locations.some(item => item.exists) };
}

function propertiesBody(options: StubRequest) {
  let request: JsonBody = {};
  try { request = JSON.parse(options.body || '{}'); } catch (error) {}
  const names: string[] = request.names || (request.name ? [request.name] : []);
  return { success: true, properties: names.map(name => ({
    name: name, path: '/tmp/slowremote/' + name, is_dir: false, is_link: false,
    size: 22, mtime: 1791875271, permissions: '-rw-r--r--', mode: 420,
    owner: '1000', group: '1000' })) };
}

function mockSiteSubline(site: JsonBody) {
  const proto = site.protocol || 'sftp';
  if (proto === 'local') {
    const left = site.local_dir || '';
    const right = site.other_local_dir || '';
    return left && right ? 'local · ' + left + ' ↔ ' + right : (left ? 'local · ' + left : 'local');
  }
  const host = site.host || '';
  const port = site.port ? ':' + site.port : '';
  const user = site.username ? site.username + '@' : '';
  return host ? proto + '://' + user + host + port : proto;
}

function commanderLogicBody(path: string, options?: StubRequest) {
  let request: JsonBody = {};
  try { request = JSON.parse((options && options.body) || '{}'); } catch (error) {}
  if (path === '/api/checksum/manifest') {
    const results: { name: string; checksum?: string }[] = Array.isArray(request.results) ? request.results : [];
    const lines = results
      .filter(r => r && r.checksum && r.name)
      .map(r => String(r.checksum).toLowerCase() + '  ' + r.name);
    const manifest = lines.join('\n') + (lines.length ? '\n' : '');
    const alg = String(request.algorithm || 'sha-256').toLowerCase().replace(/[^a-z0-9]/g, '') || 'sha256';
    const names = Array.isArray(request.names) && request.names.length
      ? request.names
      : results.map(r => r && r.name).filter(Boolean);
    const defaultFilename = names.length === 1 ? (names[0] + '.' + alg) : (alg.toUpperCase() + 'SUMS');
    return { success: true, manifest, default_filename: defaultFilename };
  }
  if (path === '/api/checksum/verify') {
    const raw = String(request.expected || '').trim();
    const results: { name: string; checksum?: string }[] = Array.isArray(request.results) ? request.results : [];
    const lines = raw ? raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean) : [];
    let bare: string | null = null;
    const byLeaf: Record<string, string> = Object.create(null);
    if (lines.length === 1 && /^[0-9a-fA-F]{8,128}$/.test(lines[0]) && results.length === 1) {
      bare = lines[0].toLowerCase();
    } else {
      for (const line of lines) {
        const bsd = line.match(/^[A-Za-z0-9-]+\s*\((.+)\)\s*=\s*([0-9a-fA-F]{8,128})$/);
        if (bsd) {
          const leaf = bsd[1].trim().split(/[\\/]/).pop();
          if (leaf) byLeaf[leaf] = bsd[2].toLowerCase();
          continue;
        }
        const gnu = line.match(/^([0-9a-fA-F]{8,128})\s+[* ]?(.+)$/);
        if (gnu) {
          const leaf = gnu[2].trim().split(/[\\/]/).pop();
          if (leaf) byLeaf[leaf] = gnu[1].toLowerCase();
        }
      }
    }
    if (!bare && !Object.keys(byLeaf).length) {
      return { success: true, valid_input: false, compared: 0, matched: 0, mismatched: 0, items: [] };
    }
    let compared = 0, matched = 0, mismatched = 0;
    const items = results.map(r => {
      const actual = String((r && r.checksum) || '').trim().toLowerCase();
      const exp = bare || byLeaf[r.name];
      if (!exp || !actual) return { name: r.name || '', status: 'skipped' };
      compared += 1;
      if (actual === exp) { matched += 1; return { name: r.name || '', status: 'matched' }; }
      mismatched += 1;
      return { name: r.name || '', status: 'mismatched' };
    });
    return { success: true, valid_input: true, compared, matched, mismatched, items };
  }
  if (path === '/api/compare-directories') {
    const mode = request.criteria || 'time_or_size';
    const includeDirs = request.include_dirs !== false;
    const local: StubEntry[] = Array.isArray(request.local_entries) ? request.local_entries : [];
    const remote: StubEntry[] = Array.isArray(request.remote_entries) ? request.remote_entries : [];
    const lMap = new Map(local.map(e => [e.name, e]));
    const rMap = new Map(remote.map(e => [e.name, e]));
    const differs = (entry: StubEntry, other: StubEntry | undefined) => {
      const eDir = !!(entry.is_dir && !(entry.is_symlink || String(entry.permissions || '').startsWith('l')));
      if (!other) return !(eDir && !includeDirs);
      const oDir = !!(other.is_dir && !(other.is_symlink || String(other.permissions || '').startsWith('l')));
      if (eDir || oDir) return false;
      const em = Number(entry.mtime || 0);
      const om = Number(other.mtime || 0);
      if (mode === 'missing') return false;
      if (mode === 'size') return entry.size !== other.size;
      if (mode === 'time') return em > 0 && om > 0 && em > om;
      if (mode === 'both' || mode === 'newer_or_size') return (em > 0 && om > 0 && em > om) || entry.size !== other.size;
      return (em > 0 && om > 0 && em > om) || ((em === 0 || om === 0 || em === om) && entry.size !== other.size);
    };
    return {
      success: true,
      criteria: mode,
      include_dirs: includeDirs,
      local_selected: local.filter(e => differs(e, rMap.get(e.name))).map(e => e.name),
      remote_selected: remote.filter(e => differs(e, lMap.get(e.name))).map(e => e.name),
    };
  }
  if (path === '/api/session/prepare-key-install') {
    const sess = Object.assign({}, request.session || {});
    delete sess.password;
    delete sess.key_passphrase;
    delete sess.proxy_password;
    delete sess.tunnel_password;
    delete sess.tunnel_passphrase;
    sess.keyfile = request.reference;
    return { success: true, session: sess };
  }
  return undefined;
}

/* Key/Session backups: one answer shape for every phase of the page, so both
 * invoke stubs below can speak it. */
function vaultBackupBody(path: string, options?: StubRequest) {
  let request: JsonBody = {};
  try { request = JSON.parse((options && options.body) || '{}'); } catch (error) {}
  if (path === '/api/vault/inspect-backup') {
    const raw = Buffer.from(String(request.data_base64 || ''), 'base64');
    const magic = Buffer.from('sshboss-', 'ascii');
    const encrypted = raw.length >= magic.length && raw.subarray(0, magic.length).equals(magic);
    return { success: true, encrypted };
  }
  if (path === '/api/vault/summarize-sessions') {
    const sessions = (request.sessions || []).map((site: JsonBody) => Object.assign({}, site, {
      subline: mockSiteSubline(site),
      export_has_password: !!(site.has_password || site.has_proxy_password || site.has_tunnel_password),
      export_has_key_passphrase: !!(site.has_key_passphrase || site.has_tunnel_passphrase),
      export_has_ssh_key: !!(
        site.private_key ||
        site.keyfile ||
        site.tunnel_private_key ||
        site.sshboss_public_key_file ||
        site.sshboss_tunnel_public_key_file ||
        (site.tunnel && site.tunnel.keyfile)
      ),
    }));
    return { success: true, sessions };
  }
  if (path === '/api/backup/portable-export') {
    if (Object.hasOwn(responses, path)) return responses[path];
    const out: JsonBody = { success: true, filename: 'keys-26-11-15-00.sshboss', data_base64: 'U1NIQkJBSzE=' };
    if (request.save_dir) out.saved_path = request.save_dir.replace(/\/+$/, '') + '/keys-26-11-15-00.sshboss';
    return out;
  }
  if (path === '/api/backup/review') {
    if (Object.hasOwn(responses, path)) return responses[path];
    return { success: true, revision: 'c'.repeat(64), categories: mockState.keyOnlyScan
    ? [{ name: 'ssh_keys', included: true, items: [{ name: 'key1', kind: 'added' }] }]
    : [{ name: 'sessions', included: true, items: [
      { name: 'gui/test', kind: 'conflict' }, { name: 'backup/restored', kind: 'added' },
    ] }] };
  }
  if (path === '/api/backup/commit') return { success: true };
  if (path === '/api/backup/import') return { success: true };
  if (path === '/api/vault/export') {
    const filename = 'keys-26-11-15-00.sshboss';
    const out: JsonBody = { success: true,
      filename: filename,
      data_base64: 'W10=',
      entry_count: (request.sessions || []).length };
    if (request.save_dir) out.saved_path = request.save_dir.replace(/\/+$/, '') + '/' + filename;
    return out;
  }
  if (path === '/api/vault/scan') {
    if (mockState.keyOnlyScan) return { success: true, encrypted: true, fingerprint: 'b'.repeat(64), destination_revision: 'c'.repeat(64), ignored_entries: 0, entry_count: 0, vault_key_count: 1, entries: [] };
    return { success: true, encrypted: true, fingerprint: 'b'.repeat(64), destination_revision: 'c'.repeat(64), ignored_entries: 1,
      entry_count: 2,
      entries: [
        { name: 'GUI/test', protocol: 'sftp', host: '127.0.0.1', port: 2222,
          username: 'user', subline: 'sftp://user@127.0.0.1:2222',
          has_password: true, has_key_passphrase: true,
          has_ssh_key: false, exists_in_store: true },
        { name: 'backup/restored', protocol: 'webdavs', host: 'dav.example.test', port: 443,
          username: 'build', subline: 'webdavs://build@dav.example.test:443',
          has_password: false, has_key_passphrase: false,
          has_ssh_key: true, exists_in_store: false }
      ] };
  }
  if (path === '/api/vault/import') {
    return { success: true, imported: (request.sessions || []).length,
      skipped_existing: 0, ignored_entries: 1 };
  }
  return undefined;
}

const calls: StubCall[] = [];
const nativeCallbacks = new Map<number, (event: unknown) => unknown>();
const nativeListeners: InvokeArgs[] = [];
const errors: string[] = [];
const confirmMessages: string[] = [];
const mockState: {
  confirmResult: boolean;
  keyOnlyScan: boolean;
  delayedTabOpen: Promise<unknown> | null;
  LOCAL_DIRS: Record<string, unknown[]>;
  REMOTE_DIRS: Record<string, unknown[]>;
} = {
  confirmResult: true,
  keyOnlyScan: false,
  delayedTabOpen: null,
  LOCAL_DIRS: {},
  REMOTE_DIRS: {},
};

const dom = new JSDOM(html, {
  url: 'http://localhost:8080/',
  runScripts: 'dangerously',
  pretendToBeVisual: true,
  beforeParse(window) {
    window.__testHostCapabilities = (platform: HostPlatform = 'linux', overrides: Partial<HostCapabilitiesResponse> = {}) => {
      const known = HOST_CAPABILITY_PROFILES[platform];
      const base = known || HOST_CAPABILITY_PROFILES.linux;
      return Object.assign({}, base, { platform }, overrides);
    };
    window.TextEncoder = TextEncoder;
    // The page has one backend: the native shell's in-process IPC. A network
    // request would mean the browser host came back.
    window.fetch = () => {
      throw new Error('the page must not use fetch(): there is no HTTP host');
    };
    /* The build stamps the Alaska Standard Time version (YY-MM-DD-HH)
     * into the page; a page built by `cargo xtask ui-build` overrides this
     * seed with the real stamp. Seeding it keeps this suite runnable against
     * the bare source page as well. */
    window.SSHBossBuildVersion = '00-01-02-03';

      // CodeMirror measures text with Range rects and schedules with rAF;
      // jsdom has neither (pretendToBeVisual below only adds rAF). Zero
      // rects are fine headless: nothing depends on the measurements.
      if (typeof window.requestAnimationFrame !== 'function') {
        window.requestAnimationFrame = callback => window.setTimeout(callback, 0);
        window.cancelAnimationFrame = id => window.clearTimeout(id);
      }
      if (window.Range && typeof window.Range.prototype.getClientRects !== 'function') {
        const emptyRect = { x: 0, y: 0, left: 0, top: 0, right: 0, bottom: 0,
          width: 0, height: 0, toJSON: () => ({}) };
        window.Range.prototype.getBoundingClientRect = () => emptyRect;
        window.Range.prototype.getClientRects = () => ({
          length: 0,
          item: () => null,
          [Symbol.iterator]: [][Symbol.iterator],
        });
      }
    /* jsdom has no canvas and says so loudly, but the in-page terminal is a
     * real canvas renderer, so it needs a context to draw into. A recorder is
     * enough: this suite is about the page handing the model's frames to the
     * terminal, not about what the pixels look like - and a terminal that
     * cannot get a context would be a terminal nobody can see, which is a
     * separate thing worth failing on. */
    const drawable = () => {
      const context = {
        font: '', fillStyle: '', textBaseline: '',
        setTransform() {}, fillRect() {}, fillText() {},
        measureText: (text: string) => ({ width: String(text).length * 8.8 }),
        getContext() { return context; },
      };
      return context;
    };
    window.HTMLCanvasElement.prototype.getContext = fakeContext(drawable);
    /* The export downloads the backup through a temporary object URL; jsdom
     * cannot create one, so a stub keeps the download path testable. */
    window.URL.createObjectURL = () => 'blob:key-session-export';
    window.URL.revokeObjectURL = () => {};
    window.__TAURI_INTERNALS__ = {
      transformCallback(callback: (event: unknown) => unknown) { const id = nativeCallbacks.size + 1; nativeCallbacks.set(id, callback); return id; },
      invoke: async (cmd: string, args: InvokeArgs) => {
        if (cmd === 'plugin:event|listen') {
          if (typeof args.handler !== 'number' || !nativeCallbacks.has(args.handler)) throw new Error('invalid Tauri callback ID');
          nativeListeners.push(args);
          return 1;
        }
        if (cmd === 'plugin:event|unlisten') return {};
        if (cmd === 'sshboss_biometric_status') return { available: true, enabled: false };
        if (cmd === 'sshboss_biometric_unlock') return { success: true };
        if (cmd === 'sshboss_biometric_disable' || cmd === 'sshboss_biometric_enroll') return { success: true };
        if (cmd === 'sshboss_share_files') return { success: true };
        if (cmd.startsWith('sshboss_foreground_')) return { success: true, running: true };
        if (cmd === 'sshboss_open_external_uri') return { opened: true };
        if (cmd === 'sshboss_invoke') return invoke(args.envelope);
        return { success: true };
      }
    };
    const invoke = (envelope: InvokeArgs) => {
      const method = String(envelope.method || 'GET').toUpperCase();
      const options: StubRequest = { method: method };
      if (envelope.body && Object.keys(envelope.body).length) {
        options.body = JSON.stringify(envelope.body);
      }
      const url = String(envelope.path);
      const path = url.split('?')[0];
      calls.push({ path: path, url: String(url), options: options as StubCall['options'] });
      if (path === '/api/tabs/open' && mockState.delayedTabOpen) return mockState.delayedTabOpen;
      let body = responses[path];
      if (path === '/api/custom-commands') {
        body = customCommandsBody(options);
      }
      if (path === '/api/preferences') {
        body = preferencesBody(options);
      }
      if (path === '/api/cleanup') {
        body = cleanupBody(options);
      }
      if (path === '/api/remote/properties') {
        body = propertiesBody(options);
      }
      if (path === '/api/remote/rights') {
        body = { success: true, changed: 1, results: [], error: '' };
      }
      if (path === '/api/remote/transfer') {
        body = { success: true, tasks: [{ id: 9, type: 'Copy (remote)', status: 'Queued' }] };
      }
      if (path === '/api/workspaces/save') {
        let request: JsonBody = {};
        try { request = JSON.parse(options.body || '{}'); } catch (error) {}
        body = { success: true, workspace: { name: request.name || 'demo', tab_count: 2 } };
      }
      if (path === '/api/workspaces/open') {
        body = { success: true, opened: [3, 4], failed: [], active_tab: 4 };
      }
      if (path === '/api/workspaces/delete') {
        body = { success: true };
      }
      if (path === '/api/bookmarks') {
        const side = /[?&]side=([a-z]+)/.exec(String(url));
        const stored = responses['/api/bookmarks'].bookmarks;
        body = { success: true, file: '/tmp/cfg/bookmarks.json',
          bookmarks: side ? stored[side[1]] : stored };
      }
      if (path === '/api/session/url' && !responses['/api/session/url']) {
        const include = /[?&]password=1(?:&|$)/.test(String(url));
        const mockUrl = include
          ? 'sftp://user:secret%20word@127.0.0.1:2222/tmp/slowremote/'
          : 'sftp://user@127.0.0.1:2222/tmp/slowremote/';
        body = { success: true,
          url: mockUrl,
          open_command: 'open sftp://user@127.0.0.1:2222/tmp/slowremote/',
          script_snippet: 'open "' + mockUrl + '"\ncd "/tmp/slowremote"',
          openssh_command: "sftp -P 2222 user@127.0.0.1:'/tmp/slowremote'",
          path: '/tmp/slowremote', include_password: include,
          has_password: true, protocol: 'sftp', host: '127.0.0.1' };
      }
      if (path === '/api/sessions/import' &&
          (options.method || 'GET').toUpperCase() === 'POST') {
        let request: JsonBody = {};
        try { request = JSON.parse(options.body || '{}'); } catch (error) {}
        body = { success: true, source: request.source, path: '/home/user/.ssh/config',
          imported: request.names || [], skipped: [],
          sessions: (responses['/api/sessions'] || {}).sessions || [],
          file: '/tmp/cfg/sessions.ini' };
      }
      const vaultBody = vaultBackupBody(path, options);
      if (vaultBody !== undefined) { body = vaultBody; }
      const logicBody = commanderLogicBody(path, options);
      if (logicBody !== undefined) { body = logicBody; }
      if (path === '/api/remote/search') {
        let request: JsonBody = {};
        try { request = JSON.parse(options.body || '{}'); } catch (error) {}
        if (request.search_contents) {
          body = { success: true, matches: [
            { path: '/tmp/slowremote/keep.txt', name: 'keep.txt', is_dir: false,
              size: 22, permissions: '-rw-r--r--', line: 3,
              snippet: 'Needle <example>' }
          ], truncated: false, scanned: 4, skipped: 1, bytes_scanned: 64 };
        }
      }
      if (path === '/api/custom-commands') {
        let request: JsonBody = {};
        try { request = JSON.parse(options.body || '{}'); } catch (error) {}
        if (request.action === 'list') {
          body = { success: true, commands: [
            { name: 'Checksum', command: 'checksum sha-256 {file}', scope: 'remote' }
          ] };
        } else if (request.action === 'run') {
          body = { success: true, scope: 'remote', results: request.filenames.map((file: string) => ({
            file, success: true, exit_code: 0, stdout: 'SHA-256 verified', stderr: ''
          })) };
        }
      }
      if (body === undefined) {
        return Promise.resolve({ status: 200, payload: { success: true } });
      }
      return Promise.resolve({ status: 200, payload: body });
    };
    window.prompt = () => 'asked';
    window.confirm = (message = '') => { confirmMessages.push(message); return mockState.confirmResult; };
    window.alert = () => {};
    window.addEventListener('error', event => errors.push('window error: ' + event.message));
    window.addEventListener('unhandledrejection', event =>
      errors.push('unhandled rejection: ' + event.reason));
  }
});

const window = dom.window as PageWindow;

const failures: string[] = [];

function check(name: string, condition: unknown, extra?: unknown) {
  const status = condition ? 'ok  ' : 'FAIL';
  console.log(status + ' ' + name + (condition || !extra ? '' : ' -- ' + extra));
  if (!condition) {
    failures.push(name + (extra ? ' -- ' + extra : ''));
    process.exitCode = 1;
  }
}

function text(id: string) {
  const node = window.document.getElementById(id);
  return node ? node.textContent.trim() : '<missing #' + id + '>';
}

/* An error is an entry in the Logs panel, not a popup: a refusal is read back
 * from the panel, and the toast only carries the notices that confirm an
 * action. The panel keeps everything the page logged, so these assertions ask
 * how often a message is in it, not whether it is the only thing there. */
function errorLog() {
  return text('logOutput');
}

/* The entry an action just added, which is what the popup used to show: the
 * panel keeps everything, so a check about one failure reads the last line. */
function lastLogLine() {
  const box = window.document.getElementById('logOutput');
  return box && box.lastElementChild ? box.lastElementChild.textContent : '<no log entry>';
}

function countIn(haystack: string, needle: string) {
  return haystack.split(needle).length - 1;
}

function value(id: string) {
  const node = window.document.getElementById(id);
  return node ? node.value : '<missing #' + id + '>';
}

function options(id: string): HTMLOptionElement[] {
  const node = window.document.getElementById(id);
  return node ? Array.prototype.slice.call(node.options) : [];
}


  const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

  return {
    fs,
    path,
    JSDOM,
    PAGE,
    html,
    themeCss,
    iconSvg,
    LOCAL_ENTRIES,
    REMOTE_ENTRIES,
    responses,
    customCommandsBody,
    preferencesBody,
    cleanupBody,
    propertiesBody,
    commanderLogicBody,
    vaultBackupBody,
    calls,
    nativeCallbacks,
    nativeListeners,
    errors,
    failures,
    confirmMessages,
    mockState,
    dom,
    window,
    doc: window.document,
    wait,
    check,
    text,
    errorLog,
    lastLogLine,
    countIn,
    value,
    options,
  };
}

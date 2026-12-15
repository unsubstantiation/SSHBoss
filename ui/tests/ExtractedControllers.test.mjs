import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import {
  createWorkspacesBookmarksController,
  createSessionInterchangeController,
  createSearchAndKudController,
  createCustomCommandsController,
  createSynchronizationController,
  createEditorModalController,
  createRemoteDesktopController,
  createVaultAndBackupController,
  createSiteManagerController,
  createTransferAndPreferencesController,
  createPropertiesAndRemoteOpsController,
} from '../dist/sshboss-core.mjs';

test('createWorkspacesBookmarksController opens bookmarks, filters rows, and reorders entries', async () => {
  const dom = new JSDOM(`<!doctype html>
    <div id="bookmarksModal"></div>
    <select id="bookmarkScopeSelect"><option value="remote" selected>remote</option><option value="local">local</option><option value="both">both</option></select>
    <input id="bookmarkSearchInput" value="" />
    <div id="bookmarkList"></div>
    <div id="bookmarkStatus"></div>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  const posts = [];
  const state = {
    local: { path: '/home/tester' },
    remote: { path: '/srv/deploy' },
    workspaces: [],
  };
  const ctrl = createWorkspacesBookmarksController({
    $,
    doc,
    t: (key) => key,
    tn: (s, p, n) => (n === 1 ? s : p).replace('{count}', String(n)),
    sideLabel: (side) => side,
    state,
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (raw, fb) => String(raw || fb),
    refreshStatus: async () => {},
    refreshPanes: async () => {},
    refreshQueue: () => {},
    loadLocal: async () => {},
    loadRemote: async () => {},
    automaticChallenges: [],
    showNextAutomaticChallenge: () => {},
    apiGet: async () => ({
      success: true,
      bookmarks: [
        { name: 'deploy-dir', path: '/srv/deploy' },
        { name: 'logs-dir', path: '/var/log' },
      ],
    }),
    apiPost: async (url, body) => {
      posts.push([url, body]);
      return {
        success: true,
        bookmarks: [
          { name: 'logs-dir', path: '/var/log' },
          { name: 'deploy-dir', path: '/srv/deploy' },
        ],
      };
    },
  });

  await ctrl.openBookmarks('remote');
  assert.equal(doc.querySelectorAll('#bookmarkList .site-item').length, 2);

  doc.getElementById('bookmarkSearchInput').value = 'logs';
  ctrl.filterBookmarksView();
  assert.equal(doc.querySelectorAll('#bookmarkList .site-item').length, 1);

  doc.getElementById('bookmarkSearchInput').value = '';
  await ctrl.reorderBookmark('remote', 'logs-dir', 'up');
  assert.ok(
    posts.some(
      ([url, body]) =>
        url === '/api/bookmarks/reorder' &&
        body.side === 'remote' &&
        body.name === 'logs-dir' &&
        body.direction === 'up',
    ),
  );
});

test('createSessionInterchangeController parses session URLs and manages cached host keys', async () => {
  const dom = new JSDOM(`<!doctype html>
    <input id="pasteSessionUrlInput" value="sftp://ubuntu@10.0.0.9:2222/" />
    <input id="hostKeysSearchInput" value="" />
    <div id="hostKeysList"></div>
    <div id="hostKeysStatus"></div>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  let filled = null;
  const ctrl = createSessionInterchangeController({
    $,
    doc,
    t: (key) => key,
    tn: (s, p, n) => (n === 1 ? s : p).replace('{count}', String(n)),
    state: { selectedSite: null },
    activeTab: () => null,
    hostCaps: () => ({ nativeIpc: true }),
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (raw, fb) => String(raw || fb),
    openSiteManager: async () => {},
    fillSiteForm: (session) => {
      filled = session;
    },
    connectFromSiteManager: async () => {},
    loadSessions: async () => {},
    apiGet: async (url) => {
      if (url === '/api/hostkeys') {
        return {
          success: true,
          entries: [
            { host: 'prod.example.com', port: 22, algorithm: 'ssh-ed25519', fingerprint: 'SHA256:abc' },
            { host: 'stage.example.com', port: 22, algorithm: 'ssh-ed25519', fingerprint: 'SHA256:def' },
          ],
        };
      }
      return { success: true };
    },
    apiPost: async (url) => {
      if (url === '/api/session/url') {
        return {
          success: true,
          session: { host: '10.0.0.9', port: 2222, username: 'ubuntu', protocol: 'sftp' },
        };
      }
      return { success: true };
    },
    clipboard: { writeText: async () => {} },
  });

  await ctrl.loadPastedUrlIntoSiteManager();
  assert.ok(filled);
  assert.equal(filled.host, '10.0.0.9');
  assert.equal(filled.port, 2222);

  await ctrl.openHostKeysManager();
  assert.equal(doc.querySelectorAll('#hostKeysList .site-item').length, 2);
  doc.getElementById('hostKeysSearchInput').value = 'stage';
  ctrl.filterCachedHostKeys();
  assert.equal(doc.querySelectorAll('#hostKeysList .site-item').length, 1);
});

test('createSearchAndKudController submits bounded search parameters and renders match rows', async () => {
  const dom = new JSDOM(`<!doctype html>
    <select id="searchTarget"><option value="remote" selected>remote</option><option value="local">local</option></select>
    <input id="searchPath" value="/var/www" />
    <input id="searchPattern" value="*.conf" />
    <input id="searchContents" type="checkbox" checked />
    <input id="searchText" value="listen" />
    <input id="searchCase" type="checkbox" checked />
    <select id="searchEncoding"><option value="auto" selected>auto</option></select>
    <input id="searchMinSize" value="10" />
    <select id="searchMinSizeUnit"><option value="1" selected>B</option></select>
    <input id="searchMaxSize" value="4096" />
    <select id="searchMaxSizeUnit"><option value="1" selected>B</option></select>
    <input id="searchModifiedAfter" value="" />
    <input id="searchModifiedBefore" value="" />
    <div id="searchSummary"></div>
    <div id="searchResults"></div>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  let postedBody = null;
  const ctrl = createSearchAndKudController({
    $,
    doc,
    t: (key) => key,
    tn: (s, p, n) => (n === 1 ? s : p).replace('{count}', String(n)),
    state: {
      focusPane: 'remote',
      connected: true,
      local: { path: '/home/tester', selected: new Set() },
      remote: { path: '/var/www', selected: new Set() },
    },
    activeTab: () => ({ id: 3, connected: true, is_local: false }),
    tabId: () => 3,
    populateEncodingSelects: () => {},
    selectEncoding: () => 'auto',
    formatBytes: (n) => `${n} B`,
    escapeHtml: (s) => String(s ?? ''),
    localParentPath: (p) => p,
    parentPath: (p) => p,
    isSafPath: () => false,
    loadLocal: async () => {},
    loadRemote: async () => {},
    renderPane: () => {},
    openEditor: async () => {},
    transferOptions: () => ({}),
    queueWithOverwriteDecision: async () => ({ success: true }),
    refreshQueue: () => {},
    switchTab: () => {},
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (raw, fb) => String(raw || fb),
    apiPost: async (url, body) => {
      if (url === '/api/remote/search') {
        postedBody = body;
        return {
          success: true,
          matches: [{ path: '/var/www/nginx.conf', size: 128, line: 4, preview: 'listen 443 ssl;' }],
          scanned: 12,
          skipped: 0,
          bytes_scanned: 1024,
          truncated: false,
        };
      }
      return { success: true };
    },
    clipboard: { writeText: async () => {} },
  });

  await ctrl.runSearch();
  assert.ok(postedBody);
  assert.equal(postedBody.pattern, '*.conf');
  assert.equal(postedBody.case_sensitive, true);
  assert.equal(doc.querySelectorAll('#searchResults .plan-item').length, 1);
});

test('createCustomCommandsController renders templates and posts explicit confirmation on run', async () => {
  const dom = new JSDOM(`<!doctype html>
    <div id="customCommandsList"></div>
    <input id="customCmdName" value="" />
    <input id="customCmdDescription" value="" />
    <input id="customCmdCommand" value="" />
    <select id="customCmdScope"><option value="remote" selected>remote</option><option value="local">local</option></select>
    <input id="customCmdDirs" type="checkbox" />
    <div id="customCommandsResult"></div>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  const posts = [];
  let confirmCount = 0;
  const cmd = { name: 'Checksum', description: 'SHA-256', command: 'sha256sum !', scope: 'remote', apply_to_directories: false };
  const ctrl = createCustomCommandsController({
    $,
    doc,
    t: (key) => key,
    tn: (s, p, n) => (n === 1 ? s : p).replace('{count}', String(n)),
    sideLabel: (side) => side,
    state: {
      focusPane: 'remote',
      local: { entries: [] },
      remote: { entries: [{ name: 'app.tar.gz', is_dir: false }] },
    },
    selectedNames: () => ['app.tar.gz'],
    tabId: () => 1,
    openModal: () => {},
    toast: () => {},
    errorMessage: (raw, fb) => String(raw || fb),
    refreshPanes: async () => {},
    confirmDialog: () => {
      confirmCount++;
      return true;
    },
    promptDialog: () => '',
    apiPost: async (url, body) => {
      posts.push([url, body]);
      if (body?.action === 'list') {
        return { success: true, commands: [cmd] };
      }
      if (body?.action === 'preview') {
        return {
          success: true,
          chosen_names: ['app.tar.gz'],
          prompts: [],
          preview: 'sha256sum app.tar.gz',
        };
      }
      if (body?.action === 'run') {
        return {
          success: true,
          results: [{ file: 'app.tar.gz', success: true, stdout: 'deadbeef  app.tar.gz\n', stderr: '' }],
        };
      }
      return { success: true };
    },
  });

  await ctrl.openCustomCommands();
  ctrl.selectCustomCommand(0);
  assert.equal(doc.getElementById('customCmdName').value, 'Checksum');
  await ctrl.runCustomCommand();
  assert.equal(confirmCount, 1);
  assert.ok(posts.some(([, body]) => body?.action === 'run' && body?.name === 'Checksum'));
  assert.ok(doc.getElementById('customCommandsResult').textContent.includes('deadbeef'));
});

test('createSynchronizationController toggles child/ancestor exclusions and queues remaining items', async () => {
  const dom = new JSDOM(`<!doctype html>
    <input id="syncLocal" value="/local" />
    <input id="syncRemote" value="/remote" />
    <select id="syncMode"><option value="remote" selected>remote</option><option value="both">both</option></select>
    <select id="syncCriteria"><option value="either" selected>either</option><option value="checksum">checksum</option></select>
    <select id="syncConflict"><option value="skip" selected>skip</option></select>
    <input id="syncMask" value="" />
    <select id="syncTransferMode"><option value="binary" selected>binary</option></select>
    <input id="syncSpeed" value="0" />
    <input id="syncPreserveTime" type="checkbox" checked />
    <input id="syncRecursive" type="checkbox" checked />
    <input id="syncDelete" type="checkbox" />
    <input id="syncMirror" type="checkbox" />
    <select id="syncPermissions"><option value="" selected></option><option value="mode">mode</option></select>
    <input id="syncPermissionsOctal" value="0644" />
    <div id="syncHint"></div>
    <div id="syncSummary"></div>
    <div id="syncPreview"></div>
    <div id="syncPreviewBox"></div>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  const state = {
    local: { path: '/local' },
    remote: { path: '/remote' },
    syncPlan: null,
    syncExcludedPaths: new Set(),
    syncPreviewSignature: '',
  };
  let runPayload = null;
  const ctrl = createSynchronizationController({
    $,
    doc,
    t: (k) => k,
    translateReason: (r) => String(r ?? ''),
    escapeHtml: (s) => String(s ?? ''),
    state,
    tabId: () => 5,
    openModal: () => {},
    closeModal: () => {},
    switchTab: () => {},
    refreshQueue: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    confirmDialog: () => true,
    apiPost: async (url, body) => {
      if (url === '/api/sync/preview') {
        return {
          success: true,
          plan: {
            summary: { upload: 2, download: 0, unchanged: 0, conflict: 0 },
            items: [
              { path: 'sub', action: 'upload', is_dir: true, reason: 'missing' },
              { path: 'sub/a.txt', action: 'upload', is_dir: false, reason: 'missing' },
              { path: 'keep.txt', action: 'upload', is_dir: false, reason: 'newer' },
            ],
          },
        };
      }
      runPayload = body;
      return { success: true };
    },
  });

  ctrl.openSynchronize();
  await ctrl.previewSynchronization();
  ctrl.toggleSyncPreviewItem('sub', false);
  assert.ok(state.syncExcludedPaths.has('sub'));
  assert.ok(state.syncExcludedPaths.has('sub/a.txt'));
  await ctrl.runSynchronization();
  assert.ok(runPayload);
  assert.deepEqual(runPayload.excluded_paths.sort(), ['sub', 'sub/a.txt']);
});

test('createEditorModalController opens remote file, tracks dirty flag, and saves changes', async () => {
  const dom = new JSDOM(`<!doctype html>
    <div id="editorModal" class="open"></div>
    <div id="editorTitle"></div>
    <div id="editorHost"></div>
    <div id="editorStatus"></div>
    <div id="editorCursorPos"></div>
    <select id="editorEncoding"></select>
    <select id="searchEncoding"></select>
    <select id="editorRetryEncoding"></select>
    <select id="editorEol"><option value="lf">lf</option><option value="crlf">crlf</option></select>
    <input id="editorBom" type="checkbox" />
    <button id="editorReloadBtn"></button>
    <button id="editorSaveBtn"></button>
    <button id="editorSaveAsBtn"></button>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  let buf = '';
  const fakeWin = {
    SSHBossEditor: {
      mount(_host, opts) {
        buf = opts.value;
        return {
          readOnly: opts.readOnly,
          destroy() {},
          focus() {},
          getValue: () => buf,
          setValue: (v) => { buf = v; },
        };
      },
    },
  };
  const state = {
    focusPane: 'remote',
    editor: null,
    local: { path: '/tmp', entries: [] },
    remote: { path: '/etc', entries: [{ name: 'app.conf', is_dir: false }] },
  };
  let savedPayload = null;
  const ctrl = createEditorModalController({
    $,
    doc,
    win: fakeWin,
    t: (k) => k,
    languageTag: 'en-US',
    state,
    activeTab: () => ({ id: 2, is_local: false }),
    tabId: () => 2,
    selectedNames: () => ['app.conf'],
    sideLabel: (s) => s,
    joinPath: (b, c) => `${b}/${c}`,
    localParentPath: (p) => p,
    parentPath: (p) => p,
    isSafPath: () => false,
    encodePath: (p) => encodeURIComponent(p),
    loadLocal: async () => {},
    loadRemote: async () => {},
    refreshPanes: async () => {},
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    apiGet: async () => ({
      success: true,
      content: 'port=8080\n',
      info: { size: 10, mtime: 1700000000, mtime_ns: '1700000000000000000', etag: '"v1"', encoding: 'UTF-8', eol: 'lf', bom: false },
    }),
    apiPost: async (_url, body) => {
      savedPayload = body;
      return { success: true, info: { mtime: 1700000001, mtime_ns: '1700000001000000000' } };
    },
  });

  await ctrl.editSelected('remote');
  ctrl.setEditorValue('port=9090\n');
  ctrl.markDirty();
  assert.equal(state.editor.dirty, true);
  await ctrl.saveEditorFile();
  assert.equal(savedPayload.content, 'port=9090\n');
  assert.equal(savedPayload.base_etag, '"v1"');
  await ctrl.closeEditor();
});

test('createRemoteDesktopController and createVaultAndBackupController validate inputs and round-trip binary base64', async () => {
  const dom = new JSDOM(`<!doctype html>
    <select id="remoteDesktopKind"><option value="rdp" selected>rdp</option><option value="x2go">x2go</option></select>
    <select id="remoteDesktopTab"></select>
    <input id="remoteDesktopHost" value="" />
    <input id="remoteDesktopPort" value="" />
    <input id="remoteDesktopTunnel" type="checkbox" checked />
    <div id="remoteDesktopTunnelRow"></div>
    <div id="x2goSessionRow"></div>
    <div id="remoteDesktopStatus"></div>
    <div id="remoteDesktopPrompt"></div>
    <div id="remoteDesktopPromptTitle"></div>
    <div id="remoteDesktopPromptBody"></div>
    <div id="remoteDesktopInstallStatus"></div>
    <button id="remoteDesktopInstallBtn"></button>
    <div id="remoteDesktopXfceChoice"></div>
    <input id="remoteDesktopXfce" type="checkbox" />
    <span id="remoteDesktopScriptState"></span>
    <button id="remoteDesktopSaveScriptBtn"></button>
    <button id="remoteDesktopResetScriptBtn"></button>
    <input id="vaultCurrentPassword" value="oldpass" />
    <input id="vaultNewPassword" value="short" />
    <input id="vaultNewPasswordConfirm" value="short" />
    <div id="vaultChangeStatus"></div>
    <button id="vaultChangeSubmit"></button>
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);
  let scriptBuf = '';
  const rd = createRemoteDesktopController({
    $,
    doc,
    t: (k) => k,
    state: { tabs: [{ id: 4, name: 'Prod', session: { protocol: 'sftp', host: '10.0.0.4', port: 22 } }], activeTab: 4 },
    hostCaps: () => ({ platform: 'linux', desktopLaunchers: true }),
    setScriptEditorValue: (_id, v) => { scriptBuf = v; },
    getScriptEditorValue: () => scriptBuf,
    normalizeScriptText: (s) => s.trim(),
    utf8ToBase64: (s) => Buffer.from(s, 'utf8').toString('base64'),
    openTerminal: async () => true,
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    apiGet: async () => ({ success: true }),
    apiPost: async () => ({ success: true, available: true }),
  });
  rd.openRemoteDesktop(4);
  assert.equal(doc.getElementById('remoteDesktopPort').value, '3389');
  assert.equal(rd.isAndroidDesktopTunnelKeepaliveRunning(), false);

  // Regression: Android X2Go port & session synchronization when activeTab is
  // non-SSH/local, when switching sessions, or when switching from RDP to X2Go.
  const desktopChecks = [];
  const multiState = {
    tabs: [
      { id: 1, name: 'Local files', connected: true, session: { protocol: 'local' } },
      { id: 2, name: 'Win RDP', connected: true, session: { protocol: 'rdp', host: 'box.test', port: 3390 } },
      { id: 3, name: 'Android Termux SSH', connected: true, session: { protocol: 'sftp', host: 'box.test', port: 8022 } },
      { id: 4, name: 'Alt SSH', connected: true, session: { protocol: 'x2go', host: 'alt.test', port: 2222 } },
    ],
    activeTab: 1,
  };
  const rdAndroid = createRemoteDesktopController({
    $,
    doc,
    t: (k) => k,
    state: multiState,
    hostCaps: () => ({ platform: 'android', desktopLaunchers: true }),
    setScriptEditorValue: (_id, v) => { scriptBuf = v; },
    getScriptEditorValue: () => scriptBuf,
    normalizeScriptText: (s) => s.trim(),
    utf8ToBase64: (s) => Buffer.from(s, 'utf8').toString('base64'),
    openTerminal: async () => true,
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    apiGet: async () => ({ success: true }),
    apiPost: async (path, body) => {
      if (path === '/api/desktop/check') desktopChecks.push(body);
      return { success: true, available: true, via_ssh: true, desktop_checked: true, desktop: 'XFCE' };
    },
  });

  // 1) Opening while activeTab is a local tab selects the connected SSH carrier (port 8022).
  doc.getElementById('remoteDesktopKind').value = 'rdp';
  rdAndroid.openRemoteDesktop();
  assert.equal(doc.getElementById('remoteDesktopTab').value, '3');
  assert.equal(doc.getElementById('remoteDesktopPort').value, '3389');

  // 2) Editing Display/Port in RDP mode (e.g. typing 50) then switching Kind to X2Go
  //    always resets port to the SSH session's actual port (8022) and disables manual edits.
  doc.getElementById('remoteDesktopPort').value = '50';
  rdAndroid.remoteDesktopSelectionChanged();
  doc.getElementById('remoteDesktopKind').value = 'x2go';
  rdAndroid.remoteDesktopKindChanged();
  assert.equal(doc.getElementById('remoteDesktopPort').value, '8022');
  assert.equal(doc.getElementById('remoteDesktopPort').disabled, true);
  assert.equal(doc.getElementById('remoteDesktopHost').value, '');
  assert.equal(doc.getElementById('remoteDesktopHost').disabled, true);
  assert.deepEqual(
    { tab: desktopChecks.at(-1).tab, kind: desktopChecks.at(-1).kind, host: desktopChecks.at(-1).host, port: desktopChecks.at(-1).port },
    { tab: 3, kind: 'x2go', host: '', port: 8022 },
  );

  // 3) Switching #remoteDesktopTab to another SSH/X2Go session on port 2222 updates #remoteDesktopPort.
  doc.getElementById('remoteDesktopTab').value = '4';
  rdAndroid.remoteDesktopSelectionChanged();
  assert.equal(doc.getElementById('remoteDesktopPort').value, '2222');
  assert.deepEqual(
    { tab: desktopChecks.at(-1).tab, kind: desktopChecks.at(-1).kind, host: desktopChecks.at(-1).host, port: desktopChecks.at(-1).port },
    { tab: 4, kind: 'x2go', host: '', port: 2222 },
  );

  // 4) Opening on an RDP tab (3390, host='box.test') then switching Kind to X2Go
  //    selects the matching SSH session on box.test:8022 and clears RDP host/port.
  rdAndroid.openRemoteDesktop(2);
  assert.equal(doc.getElementById('remoteDesktopKind').value, 'rdp');
  assert.equal(doc.getElementById('remoteDesktopHost').value, 'box.test');
  assert.equal(doc.getElementById('remoteDesktopPort').value, '3390');
  doc.getElementById('remoteDesktopKind').value = 'x2go';
  rdAndroid.remoteDesktopKindChanged();
  assert.equal(doc.getElementById('remoteDesktopTab').value, '3');
  assert.equal(doc.getElementById('remoteDesktopHost').value, '');
  assert.equal(doc.getElementById('remoteDesktopPort').value, '8022');
  assert.deepEqual(
    { tab: desktopChecks.at(-1).tab, kind: desktopChecks.at(-1).kind, host: desktopChecks.at(-1).host, port: desktopChecks.at(-1).port },
    { tab: 3, kind: 'x2go', host: '', port: 8022 },
  );

  const vb = createVaultAndBackupController({
    $,
    doc,
    t: (k) => k,
    state: { local: { path: '/tmp' }, remote: { path: '/' } },
    openModal: () => {},
    closeModal: () => {},
    apiPost: async () => ({ success: true }),
    requireLocalVaultUnlock: async () => {},
    loadTransferSettings: async () => {},
    loadSessions: async () => {},
    loadWorkspaces: async () => {},
    loadCustomCommands: async () => {},
    refreshStatus: async () => {},
    loadLocal: async () => {},
    loadRemote: async () => {},
    refreshQueue: async () => {},
  });
  assert.equal(vb.bytesToBase64(new Uint8Array([1, 2, 3])), 'AQID');
  await vb.changeVaultPassword();
  assert.equal(doc.getElementById('vaultChangeStatus').textContent, 'Password must be at least 8 characters and at most 1024 UTF-16 units.');
});

test('createSiteManagerController, createTransferAndPreferencesController, and createPropertiesAndRemoteOpsController work in isolation', async () => {
  const dom = new JSDOM(`<!doctype html>
    <main class="commander-main">
      <div id="localPane"></div>
      <div id="remotePane"></div>
    </main>
    <button id="explorerModeBtn"></button>
    <div id="siteList"></div>
    <input id="siteSearchInput" value="" />
    <select id="siteSortSelect"><option value="folder" selected>folder</option><option value="recent">recent</option></select>
    <div id="siteSessionsFile"></div>
    <input id="siteName" value="" />
    <select id="siteProtocol"><option value="sftp" selected>sftp</option><option value="s3">s3</option><option value="rdp">rdp</option></select>
    <input id="siteHost" value="" />
    <input id="sitePort" value="22" />
    <input id="siteUser" value="" />
    <input id="sitePassword" value="" />
    <input id="siteRememberPassword" type="checkbox" checked />
    <input id="siteKeyfile" value="" />
    <input id="siteHostkey" value="" />
    <input id="siteInitialDir" value="" />
    <input id="siteLocalDir" value="" />
  `);
  const doc = dom.window.document;
  const $ = (id) => doc.getElementById(id);

  const siteState = {
    sessions: [],
    selectedSite: null,
    sessionsFile: '',
    tabs: [],
    activeTab: 1,
    explorer: false,
    focusPane: 'local',
    local: { path: '/tmp', entries: [] },
    remote: { path: '/', entries: [] },
  };

  const sm = createSiteManagerController({
    $,
    doc,
    t: (k) => k,
    state: siteState,
    activeTab: () => null,
    canInstallVaultKey: () => false,
    escapeHtml: (s) => String(s),
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    addClientLog: () => {},
    switchTab: () => {},
    renderRemoteEmptyHub: () => {},
    refreshStatus: async () => {},
    refreshLogs: async () => {},
    loadLocal: async () => {},
    loadRemote: async () => {},
    loadTransferPresets: async () => {},
    openRemoteDesktop: () => {},
    showHostKeyChallenge: () => {},
    apiGet: async () => ({
      file: '/tmp/sessions.ini',
      sessions: [
        { name: 'Alpha', protocol: 'sftp', host: 'alpha.test', port: 22, last_used: 100 },
        { name: 'Beta', protocol: 's3', host: 's3.amazonaws.com', port: 443, last_used: 500 },
      ],
    }),
    apiPost: async () => ({ success: true }),
  });

  assert.equal(sm.defaultPort('s3'), 443);
  assert.equal(sm.defaultPort('rdp'), 3389);
  await sm.loadSessions();
  assert.equal(siteState.sessions.length, 2);
  doc.getElementById('siteSortSelect').value = 'recent';
  sm.renderSites();
  const siteLabels = Array.from(doc.querySelectorAll('#siteList .site-item > span')).map((el) => el.textContent);
  assert.deepEqual(siteLabels, ['Beta', 'Alpha']);

  const tp = createTransferAndPreferencesController({
    $,
    doc,
    t: (k) => k,
    state: siteState,
    tabId: () => 1,
    activeTab: () => ({ id: 1, connected: true }),
    selectedNames: () => [],
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    formatBytes: (n) => `${n} B`,
    switchTab: () => {},
    refreshQueue: () => {},
    getScriptEditorValue: () => '',
    setScriptEditorValue: () => {},
    normalizeScriptText: (s) => s,
    apiGet: async () => ({
      success: true,
      preferences: { preset: 'off', resume: true, filemask: '*.rs', preset_overrides: ['transfer'], transfer: 'ascii' },
    }),
    apiPost: async () => ({ success: true }),
  });
  await tp.loadTransferSettings();
  assert.deepEqual(tp.transferOptions(), {
    resume: true,
    recursive: true,
    filemask: '*.rs',
    append: false,
    resumesupport: '',
    priority: false,
    transfer: 'ascii',
    preset: 'off',
  });

  const pr = createPropertiesAndRemoteOpsController({
    $,
    doc,
    t: (k) => k,
    tn: (s) => s,
    getLanguageTag: () => 'en',
    sideLabel: (s) => s,
    state: siteState,
    tabId: () => 1,
    activeTab: () => null,
    selectedNames: () => [],
    hostCaps: () => ({}),
    safGap: () => null,
    isSymlinkEntry: () => false,
    isBrokenEntry: () => false,
    formatBytes: (n) => `${n} B`,
    formatEntryDate: () => '',
    escapeHtml: (s) => String(s),
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: (r, fb) => String(r || fb),
    addClientLog: () => {},
    switchTab: () => {},
    refreshQueue: () => {},
    refreshPanes: async () => {},
    apiGet: async () => ({ success: true, pending: [] }),
    apiPost: async () => ({ success: true }),
  });
  siteState.explorer = true;
  pr.applyExplorerMode();
  assert.equal(doc.getElementById('localPane').style.display, '');
  assert.equal(doc.getElementById('remotePane').style.display, 'none');
});



test('vault stage recovery retains unsafe stages and requires explicit confirmation', async () => {
  const dom = new JSDOM('<div id="vaultStageList"></div><div id="vaultStageStatus"></div>');
  const doc = dom.window.document;
  const posts = [];
  let confirmed = false;
  let stages = [
    { name: '.sshboss-container-11111111111111111111111111111111.tmp', status: 'duplicate' },
    { name: '.sshboss-container-22222222222222222222222222222222.tmp', status: 'divergent' },
    { name: '.sshboss-container-33333333333333333333333333333333.tmp', status: 'unreadable' },
  ];
  const controller = createVaultAndBackupController({
    $: id => doc.getElementById(id), doc, t: x => x, state: {},
    openModal: () => {}, closeModal: () => {}, confirmDialog: () => confirmed,
    apiPost: async (path, body) => {
      posts.push({ path, body });
      if (path.endsWith('/inspect')) return { success: true, stages };
      stages = stages.filter(stage => stage.name !== body.name);
      return { success: true };
    },
    requireLocalVaultUnlock: async () => true, loadTransferSettings: async () => {},
    loadSessions: async () => {}, loadWorkspaces: async () => {}, loadCustomCommands: async () => {},
    refreshStatus: async () => {}, loadLocal: async () => {}, loadRemote: async () => {}, refreshQueue: async () => {},
  });
  await controller.openVaultStageRecovery();
  assert.equal(doc.querySelectorAll('#vaultStageList button').length, 1);
  assert.match(doc.getElementById('vaultStageList').textContent, /Different authenticated contents/);
  assert.match(doc.getElementById('vaultStageList').textContent, /Unreadable/);
  doc.querySelector('#vaultStageList button').click();
  assert.equal(posts.length, 1, 'cancel does not send a removal request');
  confirmed = true;
  doc.querySelector('#vaultStageList button').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(posts[1].path, '/api/vault/stages/remove');
  assert.equal(posts[1].body.confirm, true);
  assert.equal(posts[1].body.name, '.sshboss-container-11111111111111111111111111111111.tmp');
  assert.equal(stages.length, 2);
  assert.equal(doc.querySelectorAll('#vaultStageList button').length, 0);
  dom.window.close();
});

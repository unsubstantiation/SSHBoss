import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import {
  createWorkspacesBookmarksController,
  createSessionInterchangeController,
  createSearchAndKudController,
  createCustomCommandsController,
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

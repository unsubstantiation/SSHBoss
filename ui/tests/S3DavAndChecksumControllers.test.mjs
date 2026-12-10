import assert from 'node:assert/strict';
import test from 'node:test';

test('suggestS3VersionLeafName inserts bounded version suffix before extension', async () => {
  const { suggestS3VersionLeafName } = await import('../dist/sshboss-core.mjs');
  assert.equal(
    suggestS3VersionLeafName('reports/monthly.csv', 'v123/45?67'),
    'monthly.v-v123_45_67.csv',
  );
  assert.equal(suggestS3VersionLeafName('README', 'abc'), 'README.v-abc');
  assert.equal(suggestS3VersionLeafName('.env', 'v2'), '.env.v-v2');
});

test('createS3DavToolsController keeps session lock cache private per instance', async () => {
  const { createS3DavToolsController } = await import('../dist/sshboss-core.mjs');
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        value: '',
        checked: false,
        textContent: '',
        innerHTML: '',
        appendChild() {},
      });
    }
    return elements.get(id);
  };
  getEl('davResourceName').value = 'doc.txt';
  getEl('davLockTimeout').value = '120';

  const calls = [];
  const deps = {
    $: (id) => getEl(id),
    t: (k, p) => (p ? `${k}:${JSON.stringify(p)}` : k),
    state: { local: { path: '/local' }, remote: { path: '/dav' } },
    getPreferences: () => ({ confirm_overwrite: true }),
    activeTab: () => ({ id: 3, remote_dir: '/dav' }),
    selectedNames: () => ['doc.txt'],
    openModal: () => {},
    toast: () => {},
    errorMessage: (_raw, fallback) => fallback,
    formatBytes: (n) => `${n} B`,
    joinPath: (base, leaf) => `${base.replace(/\/$/, '')}/${leaf}`,
    apiPost: async (path, body) => {
      calls.push({ path, body });
      return { success: true, token: 'opaquelocktoken:abc-123' };
    },
    refreshQueue: () => {},
    loadRemote: async () => {},
  };

  const first = createS3DavToolsController(deps);
  const second = createS3DavToolsController(deps);
  assert.equal(first.davSessionLocks, undefined);

  await first.lockDavResource();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/api/dav/lock');
  assert.equal(getEl('davLockToken').value, 'opaquelocktoken:abc-123');

  getEl('davLockToken').value = '';
  second.openDavTools();
  assert.equal(getEl('davLockToken').value, '', 'second instance must not share first lock cache');

  first.openDavTools();
  assert.equal(getEl('davLockToken').value, 'opaquelocktoken:abc-123');
});

test('createChecksumToolsController resolves and copies GNU checksum manifest without DOM globals', async () => {
  const { createChecksumToolsController } = await import('../dist/sshboss-core.mjs');
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        value: '',
        textContent: '',
        innerHTML: '',
        appendChild() {},
      });
    }
    return elements.get(id);
  };
  const stubNode = () => ({
    style: {},
    dataset: {},
    appendChild() {},
    set onclick(_fn) {},
  });
  const fakeDoc = {
    createElement: () => stubNode(),
    querySelectorAll: () => [],
  };

  let copied = '';
  const controller = createChecksumToolsController({
    $: (id) => getEl(id),
    t: (k) => k,
    sideLabel: (s) => s,
    state: {
      focusPane: 'local',
      local: { path: '/tmp', entries: [{ name: 'a.bin', is_dir: false }] },
      remote: { path: '/', entries: [] },
    },
    activeTab: () => ({ id: 1, connected: true }),
    selectedNames: () => ['a.bin'],
    openModal: () => {},
    toast: () => {},
    errorMessage: (_raw, fallback) => fallback,
    joinPath: (base, leaf) => `${base}/${leaf}`,
    propertyTable: () => stubNode(),
    refreshPanes: async () => {},
    apiPost: async (path) => {
      if (path === '/api/local/checksum') {
        return {
          success: true,
          algorithm: 'sha-256',
          results: [{ name: 'a.bin', checksum: 'deadbeef' }],
          manifest: 'deadbeef  a.bin\n',
          default_filename: 'SHA256SUMS',
        };
      }
      throw new Error(`unexpected ${path}`);
    },
    doc: fakeDoc,
    clipboard: {
      async writeText(text) {
        copied = text;
      },
    },
  });

  assert.equal(controller.checksumModalState, undefined);
  await controller.openChecksum('sha-256');
  await controller.copyChecksumManifest();
  assert.equal(copied, 'deadbeef  a.bin');
});

import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import type { ChecksumElementLike, S3DavElementLike } from '#core';
import { pageDocument } from './support/page.ts';
import type { PageElement } from './support/page.ts';

/** A request a controller sent to the service. */
interface ApiRequest {
  path: string;
  body?: any;
}

test('suggestS3VersionLeafName inserts bounded version suffix before extension', async () => {
  const { suggestS3VersionLeafName } = await import('#core');
  assert.equal(
    suggestS3VersionLeafName('reports/monthly.csv', 'v123/45?67'),
    'monthly.v-v123_45_67.csv',
  );
  assert.equal(suggestS3VersionLeafName('README', 'abc'), 'README.v-abc');
  assert.equal(suggestS3VersionLeafName('.env', 'v2'), '.env.v-v2');
});

test('createS3DavToolsController keeps session lock cache private per instance', async () => {
  const { createS3DavToolsController } = await import('#core');
  const elements = new Map<string, S3DavElementLike>();
  const getEl = (id: string) => {
    if (!elements.has(id)) {
      elements.set(id, {
        value: '',
        checked: false,
        textContent: '',
        innerHTML: '',
        appendChild: (child) => child,
      });
    }
    return elements.get(id)!;
  };
  getEl('davResourceName').value = 'doc.txt';
  getEl('davLockTimeout').value = '120';

  const calls: ApiRequest[] = [];
  const deps: Parameters<typeof createS3DavToolsController>[0] = {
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
    apiPost: async (path, body): Promise<any> => {
      calls.push({ path, body });
      return { success: true, token: 'opaquelocktoken:abc-123' };
    },
    refreshQueue: () => {},
    loadRemote: async () => {},
  };

  const first = createS3DavToolsController(deps);
  const second = createS3DavToolsController(deps);
  assert.ok(!('davSessionLocks' in first));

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

test('S3 version row buttons use click listeners for download, copy, restore and delete', async () => {
  const { createS3DavToolsController } = await import('#core');
  const dom = new JSDOM(`<!doctype html>
    <input id="s3VersionsName" />
    <input id="s3VersionsTargetName" />
    <input id="s3VersionResume" type="checkbox" />
    <div id="s3VersionsStatus"></div>
    <table><tbody id="s3VersionsList"></tbody></table>
  `);
  const doc = pageDocument(dom);
  const requests: ApiRequest[] = [];
  const refreshes: string[] = [];
  const loaded: string[] = [];
  const opened: string[] = [];
  const versions = [
    { version_id: 'v2', is_latest: true, size: 12, mtime: 1700000000 },
    { version_id: 'v1', size: 10, mtime: 1690000000 },
    { version_id: 'v0', is_delete_marker: true, mtime: 1680000000 },
  ];
  const controller = createS3DavToolsController({
    $: (id) => doc.getElementById(id),
    t: (key) => key,
    state: { local: { path: '/downloads' }, remote: { path: '/bucket' } },
    getPreferences: () => ({ confirm_overwrite: true }),
    activeTab: () => ({ id: 7, remote_dir: '/bucket' }),
    selectedNames: () => ['reports/monthly.csv'],
    openModal: (id) => { opened.push(id); },
    toast: () => {},
    errorMessage: (_raw, fallback) => fallback,
    formatBytes: (bytes) => `${bytes} B`,
    apiPost: async (path, body): Promise<any> => {
      requests.push({ path, body });
      if (path === '/api/s3/versions') return { success: true, versions };
      if (path === '/api/s3/version-download') return { success: true };
      if (path === '/api/s3/version-restore' || path === '/api/s3/version-delete') {
        return { success: true };
      }
      throw new Error(`unexpected ${path}`);
    },
    refreshQueue: () => { refreshes.push('queue'); },
    loadRemote: async (path) => { loaded.push(path); },
    confirmDialog: () => true,
    doc,
  });

  await controller.openS3Versions();
  assert.deepEqual(opened, ['s3VersionsModal']);
  const rowForVersion = (version: string) => [...doc.querySelectorAll('#s3VersionsList tr')]
    .find((row) => row.children[0]!.textContent.startsWith(version))!;
  const button = (row: PageElement, label: string) => [...row.querySelectorAll('button')]
    .find((candidate) => candidate.textContent === label)!;
  const latestRow = rowForVersion('v2');
  const oldRow = rowForVersion('v1');
  assert.ok(latestRow && oldRow && rowForVersion('v0'));
  assert.equal(button(latestRow, 'Restore'), undefined, 'latest versions cannot be restored');
  const allButtons = [...doc.querySelectorAll('#s3VersionsList button')];
  assert.equal(allButtons.length, 8);
  assert.ok(allButtons.every((control) => control.onclick === null));

  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  button(latestRow, 'Download').click();
  await settle();
  assert.equal(requests.find((request) => request.path === '/api/s3/version-download')?.body.version_id, 'v2');
  assert.deepEqual(refreshes, ['queue']);

  button(oldRow, 'Save copy').click();
  await settle();
  const copyRequest = requests.filter((request) => request.path === '/api/s3/version-download').at(-1);
  assert.equal(copyRequest?.body.version_id, 'v1');
  assert.equal(copyRequest?.body.target_name, 'monthly.v-v1.csv');
  assert.equal(doc.getElementById('s3VersionsTargetName').value, 'monthly.v-v1.csv');

  button(oldRow, 'Restore').click();
  await settle();
  assert.ok(requests.some((request) => request.path === '/api/s3/version-restore' &&
    request.body.name === 'reports/monthly.csv' && request.body.version_id === 'v1'));
  assert.deepEqual(loaded, ['/bucket']);

  button(rowForVersion('v0'), 'Delete').click();
  await settle();
  assert.ok(requests.some((request) => request.path === '/api/s3/version-delete' &&
    request.body.version_id === 'v0'));
  assert.deepEqual(loaded, ['/bucket', '/bucket']);
  dom.window.close();
});

test('createChecksumToolsController resolves and copies GNU checksum manifest without DOM globals', async () => {
  const { createChecksumToolsController } = await import('#core');
  const elements = new Map<string, ChecksumElementLike>();
  const getEl = (id: string) => {
    if (!elements.has(id)) {
      elements.set(id, {
        value: '',
        textContent: '',
        innerHTML: '',
        appendChild: (child) => child,
      });
    }
    return elements.get(id)!;
  };
  const stubNode = () => ({
    style: {},
    dataset: {},
    appendChild() {},
    addEventListener() {},
  }) as unknown as HTMLElement;
  const fakeDoc = {
    createElement: () => stubNode(),
    querySelectorAll: () => [],
  } as unknown as Document;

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
    propertyTable: () => stubNode(),
    refreshPanes: async () => {},
    apiPost: async (path): Promise<any> => {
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

  assert.ok(!('checksumModalState' in controller));
  await controller.openChecksum('sha-256');
  await controller.copyChecksumManifest();
  assert.equal(copied, 'deadbeef  a.bin');
});

test('checksum modal buttons run through click listeners', async () => {
  const { createChecksumToolsController } = await import('#core');
  const dom = new JSDOM(`<!doctype html>
    <h2 id="propertiesTitle"></h2>
    <div id="propertiesBody"></div>
    <div id="checksumVerifyStatus"></div>
    <textarea id="checksumVerifyInput"></textarea>
  `);
  const doc = pageDocument(dom);
  const requests: ApiRequest[] = [];
  const refreshes: unknown[] = [];
  let copied = '';
  const controller = createChecksumToolsController({
    $: (id) => doc.getElementById(id),
    t: (key) => key,
    sideLabel: (side) => side,
    state: {
      focusPane: 'local',
      local: { path: '/tmp/checksums', entries: [{ name: 'a.bin', is_dir: false }] },
      remote: { path: '/', entries: [] },
    },
    activeTab: () => ({ id: 1, connected: true }),
    selectedNames: () => ['a.bin'],
    openModal: () => {},
    toast: () => {},
    errorMessage: (_raw, fallback) => fallback,
    propertyTable: (rows) => {
      const table = doc.createElement('div');
      for (const [, value] of rows) {
        const row = doc.createElement('div');
        row.append(typeof value === 'string' ? doc.createTextNode(value) : value);
        table.appendChild(row);
      }
      return table;
    },
    refreshPanes: async (side) => { refreshes.push(side); },
    apiPost: async (path, body): Promise<any> => {
      requests.push({ path, body });
      if (path === '/api/local/checksum') {
        return {
          success: true,
          algorithm: body?.algorithm,
          results: [{ name: 'a.bin', checksum: 'deadbeef' }],
          manifest: 'deadbeef  a.bin\n',
          default_filename: 'SHA256SUMS',
        };
      }
      if (path === '/api/checksum/verify') {
        return {
          valid_input: true,
          items: [{ name: 'a.bin', status: 'matched' }],
          compared: 1,
          matched: 1,
          mismatched: 0,
        };
      }
      if (path === '/api/local/save') return { success: true };
      throw new Error(`unexpected ${path}`);
    },
    promptDialog: () => 'a.bin.sha256',
    clipboard: { writeText: async (text) => { copied = text; } },
    doc,
  });

  await controller.openChecksum('sha-256');
  const recalc = doc.getElementById('checksumRecalcBtn');
  const copy = doc.getElementById('checksumCopyAllBtn');
  const save = doc.getElementById('checksumSaveFileBtn');
  const verify = doc.getElementById('checksumVerifyBtn');
  assert.ok(recalc && copy && save && verify);
  for (const button of [recalc, copy, save, verify]) {
    assert.equal(button.onclick, null, `${button.id} does not use an onclick property`);
  }

  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  recalc.click();
  await settle();
  assert.equal(requests.filter((request) => request.path === '/api/local/checksum').length, 2);

  copy.click();
  await settle();
  assert.equal(copied, 'deadbeef  a.bin');

  doc.getElementById('checksumVerifyInput').value = 'deadbeef';
  verify.click();
  await settle();
  assert.match(doc.getElementById('checksumVerifyStatus').textContent, /Checksum verified/);
  assert.match(doc.querySelector('.checksum-verify-badge').textContent, /Matched/);

  save.click();
  await settle();
  const saved = requests.find((request) => request.path === '/api/local/save');
  assert.equal(saved?.body.path, '/tmp/checksums/a.bin.sha256');
  assert.deepEqual(refreshes, ['local']);
  dom.window.close();
});

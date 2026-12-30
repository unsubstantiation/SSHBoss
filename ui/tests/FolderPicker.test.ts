import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { createFolderPicker } from '#core';

const ROOTS = [
  { path: '/home/u', label: 'Home', kind: 'posix', read_only: false },
  { path: '/', label: 'File system', kind: 'posix', read_only: false },
];

const LISTINGS: Record<string, unknown> = {
  '/home/u': {
    path: '/home/u',
    entries: [
      { name: 'docs', size: 0, is_dir: true, date: '', permissions: 'drwxr-xr-x' },
      { name: 'a.txt', size: 3, is_dir: false, date: '', permissions: '-rw-r--r--' },
    ],
  },
  '/home/u/docs': {
    path: '/home/u/docs',
    entries: [
      { name: 'inner', size: 0, is_dir: true, date: '', permissions: 'drwxr-xr-x' },
    ],
  },
  '/': {
    path: '/',
    entries: [
      { name: 'home', size: 0, is_dir: true, date: '', permissions: 'drwxr-xr-x' },
    ],
  },
};

function fixture(extraDeps: Record<string, unknown> = {}) {
  const dom = new JSDOM(`<!doctype html><body>
    <input id="dir" value="/home/u">
    <select id="folderPickerRoot"></select>
    <div id="folderPickerPath"></div>
    <div id="folderPickerList"></div>
    <div id="folderPickerStatus"></div>
    <button id="folderPickerUpBtn">Up</button>
    <button id="folderPickerChooseBtn">Choose this folder</button>
  </body>`);
  const doc = dom.window.document;
  const calls: string[] = [];
  const transport: any = {
    async get(url: string) {
      if (url.startsWith('/api/local/roots')) return { success: true, roots: ROOTS };
      if (url.startsWith('/api/local/list')) {
        const path = new URL(url, 'http://localhost').searchParams.get('path') ?? '';
        return LISTINGS[path] ?? { success: true, path: path || '/home/u', entries: [] };
      }
      throw new Error(`unexpected GET ${url}`);
    },
    async post() { throw new Error('unexpected POST'); },
    async request() { throw new Error('unexpected request'); },
  };
  const picker = createFolderPicker({
    doc,
    transport,
    t: (message: string) => message,
    openModal: (id: string) => { calls.push(`open:${id}`); },
    closeModal: (id: string) => { calls.push(`close:${id}`); },
    ...extraDeps,
  } as any);
  return { dom, doc, calls, picker, input: doc.getElementById('dir') as HTMLInputElement };
}

const flush = () => new Promise(resolve => setTimeout(resolve, 10));

test('the in-page picker lists folders, descends, goes up, and fills the field', async () => {
  const { doc, calls, picker, input } = fixture();
  let changes = 0;
  input.addEventListener('change', () => { changes += 1; });

  await picker.pickLocalDirectory(input);
  assert.ok(calls.includes('open:folderPickerModal'), JSON.stringify(calls));
  const rows = [...doc.querySelectorAll('.folder-picker-row')];
  assert.deepEqual(rows.map(row => row.textContent), ['docs'],
    'only directories are listed, files are not pickable rows');
  assert.equal(doc.getElementById('folderPickerPath')!.textContent, '/home/u');
  const rootSelect = doc.getElementById('folderPickerRoot') as HTMLSelectElement;
  assert.deepEqual([...rootSelect.options].map(option => option.value), ['/home/u', '/']);
  assert.equal(rootSelect.value, '/home/u', 'the containing root is selected');

  (rows[0] as HTMLButtonElement).click();
  await flush();
  assert.equal(doc.getElementById('folderPickerPath')!.textContent, '/home/u/docs');
  assert.deepEqual(
    [...doc.querySelectorAll('.folder-picker-row')].map(row => row.textContent), ['inner']);

  const up = doc.getElementById('folderPickerUpBtn') as HTMLButtonElement;
  assert.equal(up.disabled, false);
  up.click();
  await flush();
  assert.equal(doc.getElementById('folderPickerPath')!.textContent, '/home/u');
  assert.equal(up.disabled, true, 'Up disables at the first folder opened');

  (doc.querySelector('.folder-picker-row') as HTMLButtonElement).click();
  await flush();
  (doc.getElementById('folderPickerChooseBtn') as HTMLButtonElement).click();
  assert.equal(input.value, '/home/u/docs');
  assert.equal(changes, 1, 'choosing fires a change event on the field');
  assert.ok(calls.includes('close:folderPickerModal'), JSON.stringify(calls));
});

test('switching roots in the picker navigates to that root', async () => {
  const { doc, picker, input } = fixture();
  await picker.pickLocalDirectory(input);
  const rootSelect = doc.getElementById('folderPickerRoot') as HTMLSelectElement;
  rootSelect.value = '/';
  rootSelect.dispatchEvent(new doc.defaultView!.Event('change', { bubbles: true }));
  await flush();
  assert.equal(doc.getElementById('folderPickerPath')!.textContent, '/');
  assert.deepEqual(
    [...doc.querySelectorAll('.folder-picker-row')].map(row => row.textContent), ['home']);
});

test('on Android the system folder grant fills the field without the in-page browser', async () => {
  const granted = { path: 'content://com.android.externalstorage.documents/tree/primary%3ADownload', label: 'Download', kind: 'saf_tree', read_only: false };
  const { calls, picker, input } = fixture({
    requestAndroidFolder: () => async () => granted,
  });
  input.value = '';
  await picker.pickLocalDirectory(input);
  assert.equal(input.value, granted.path);
  assert.deepEqual(calls, [], 'the in-page picker never opened');
});

test('cancelling the system folder grant leaves the field untouched', async () => {
  const { calls, picker, input } = fixture({
    requestAndroidFolder: () => async () => null,
  });
  input.value = '/home/u';
  await picker.pickLocalDirectory(input);
  assert.equal(input.value, '/home/u');
  assert.deepEqual(calls, [], 'a cancelled grant does not fall through to the browser');
});

test('append mode adds the picked folder to a separator-joined list', async () => {
  const { doc, picker, input } = fixture();
  input.value = '/home/u';
  await picker.pickLocalDirectory(input, { appendSeparator: ';' });
  (doc.querySelector('.folder-picker-row') as HTMLButtonElement).click();
  await flush();
  (doc.getElementById('folderPickerChooseBtn') as HTMLButtonElement).click();
  assert.equal(input.value, '/home/u;/home/u/docs');
});

test('path picking hands the chosen folder to the callback instead of a field', async () => {
  const { doc, picker } = fixture();
  const chosen: string[] = [];
  await picker.pickLocalDirectoryPath('/home/u', path => { chosen.push(path); });
  (doc.querySelector('.folder-picker-row') as HTMLButtonElement).click();
  await flush();
  (doc.getElementById('folderPickerChooseBtn') as HTMLButtonElement).click();
  assert.deepEqual(chosen, ['/home/u/docs']);
});

test('path picking on Android hands the granted root to the callback', async () => {
  const granted = { path: 'content://tree/shared', label: 'Shared', kind: 'saf_tree', read_only: false };
  const { calls, picker } = fixture({
    requestAndroidFolder: () => async () => granted,
  });
  const chosen: string[] = [];
  await picker.pickLocalDirectoryPath('/home/u', path => { chosen.push(path); });
  assert.deepEqual(chosen, [granted.path]);
  assert.deepEqual(calls, [], 'the in-page picker never opened');
});

test('cancelling path picking never calls the callback', async () => {
  const { picker } = fixture({
    requestAndroidFolder: () => async () => null,
  });
  const chosen: string[] = [];
  await picker.pickLocalDirectoryPath('/home/u', path => { chosen.push(path); });
  assert.deepEqual(chosen, []);
});

import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { createVaultAndBackupController } from '../dist/sshboss-core.mjs';

function setup(loadSessions) {
  const dom = new JSDOM(`<select id="backupScope"><option value="full">Full</option><option value="selected">Selected</option></select>
    <div id="backupSelection" hidden><div id="backupSessionList"></div><input type="checkbox" id="backupIncludeKeys" checked></div>
    <input id="fullBackupPassword"><input id="fullBackupConfirm"><input type="file" id="fullBackupFile">
    <div id="fullBackupStatus"></div><div id="fullBackupReview"></div><button id="fullBackupExport"></button><button id="fullBackupImport"></button>`);
  const doc = dom.window.document, requests = [];
  const state = { sessions: [], local: { path: '/saved' } };
  const noop = async () => {};
  const controller = createVaultAndBackupController({ doc, $: id => doc.getElementById(id), t: s => s, state,
    openModal() {}, closeModal() {}, apiPost: async (path, body) => { requests.push({ path, body }); return { success: true, saved_path: '/saved/file' }; },
    requireLocalVaultUnlock: noop, loadTransferSettings: noop, loadSessions: () => loadSessions(state),
    loadWorkspaces: noop, loadCustomCommands: noop, refreshStatus: noop, loadLocal: noop, loadRemote: noop, refreshQueue: noop });
  const password = () => { doc.getElementById('fullBackupPassword').value = 'password'; doc.getElementById('fullBackupConfirm').value = 'password'; };
  return { doc, requests, controller, password };
}

test('unified backup exports full or explicit selected scope', async () => {
  const { doc, requests, controller, password } = setup(async state => { state.sessions = [{ name: '<host>' }, { name: 'other' }]; });
  controller.openFullBackup(); password(); await controller.exportFullBackup();
  assert.deepEqual(requests[0].body, { password: 'password', save_dir: '/saved' });
  doc.getElementById('backupScope').value = 'selected';
  await controller.backupScopeChanged();
  assert.equal(doc.getElementById('backupSelection').hidden, false);
  assert.equal(doc.querySelector('#backupSessionList host'), null);
  controller.setBackupSessionSelection(false);
  doc.querySelector('#backupSessionList input').checked = true;
  doc.getElementById('backupIncludeKeys').checked = false;
  password(); await controller.exportFullBackup();
  assert.deepEqual(requests[1].body, { password: 'password', save_dir: '/saved', selective: true, sessions: ['<host>'], include_vault_keys: false });
  controller.setBackupSessionSelection(false); password(); await controller.exportFullBackup();
  assert.equal(requests.length, 2);
  assert.match(doc.getElementById('fullBackupStatus').textContent, /Select at least one/);
  doc.getElementById('backupIncludeKeys').checked = true;
  password(); await controller.exportFullBackup();
  assert.deepEqual(requests[2].body.sessions, []);
  assert.equal(requests[2].body.include_vault_keys, true);
});

test('failed or stale session loading cannot export a selection', async () => {
  let finish;
  const { doc, requests, controller, password } = setup(() => new Promise(resolve => { finish = resolve; }));
  controller.openFullBackup(); doc.getElementById('backupScope').value = 'selected';
  const loading = controller.backupScopeChanged(); password(); await controller.exportFullBackup();
  assert.equal(requests.length, 0);
  controller.closeFullBackup(); finish(); await loading;
  assert.equal(doc.querySelectorAll('#backupSessionList input').length, 0);
  password(); await controller.exportFullBackup(); assert.equal(requests.length, 0);
});

test('session load errors block selected export and full scope remains available', async () => {
  const { doc, requests, controller, password } = setup(async () => { throw new Error('vault locked'); });
  controller.openFullBackup(); doc.getElementById('backupScope').value = 'selected';
  await controller.backupScopeChanged();
  assert.match(doc.getElementById('fullBackupStatus').textContent, /vault locked/);
  password(); await controller.exportFullBackup(); assert.equal(requests.length, 0);
  doc.getElementById('backupScope').value = 'full'; await controller.backupScopeChanged();
  assert.equal(doc.getElementById('backupSelection').hidden, true);
  password(); await controller.exportFullBackup(); assert.equal(requests.length, 1);
});

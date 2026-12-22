import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { createVaultAndBackupController } from '#core';
import { pageDocument } from './support/page.ts';

interface BackupState { sessions: { name: string }[]; local: { path: string } }
interface BackupRequest { path: string; body?: Record<string, any> }

function setup(loadSessions: (state: BackupState) => Promise<void>, loadKeys: () => Promise<object> = async () => ({ success: true, keys: [{ reference: 'vaultkey://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', label: '<key>' }] })) {
  const dom = new JSDOM(`<div id="backupSelection">
    <input type="checkbox" data-backup-category="sessions" checked><input type="checkbox" data-backup-category="ssh_keys" checked>
    <input type="checkbox" data-backup-category="preferences" checked><div id="backupSessionList"></div><div id="backupKeyList"></div></div>
    <input id="fullBackupPassword"><input id="fullBackupConfirm"><input type="file" id="fullBackupFile">
    <div id="fullBackupStatus"></div><div id="fullBackupReview"></div><button id="fullBackupExport"></button><button id="fullBackupImport"></button>`);
  const doc = pageDocument(dom), requests: BackupRequest[] = [];
  const state: BackupState = { sessions: [], local: { path: '/saved' } };
  const noop = async () => {};
  const controller = createVaultAndBackupController({ doc, $: id => doc.getElementById(id), t: s => s, state,
    openModal() {}, closeModal() {}, apiGet: async (path): Promise<any> => { if (path === '/api/vault/keys') return loadKeys(); await loadSessions(state); return { sessions: state.sessions }; }, apiPost: async (path, body): Promise<any> => { requests.push({ path, body }); return { success: true, saved_path: '/saved/file' }; },
    requireLocalVaultUnlock: noop, loadTransferSettings: noop, loadSessions: () => loadSessions(state),
    loadWorkspaces: noop, loadCustomCommands: noop, refreshStatus: noop, loadLocal: noop, loadRemote: noop, refreshQueue: noop });
  const password = () => { doc.getElementById('fullBackupPassword').value = 'password'; doc.getElementById('fullBackupConfirm').value = 'password'; };
  return { doc, requests, controller, password };
}

test('one backup can combine chosen categories, individual sessions and SSH keys', async () => {
  const { doc, requests, controller, password } = setup(async state => { state.sessions = [{ name: '<host>' }, { name: 'other' }]; });
  await controller.loadBackupSelection();
  assert.equal(doc.querySelector('#backupSessionList host'), null);
  assert.equal(doc.querySelector('#backupKeyList key'), null);
  controller.setBackupSessionSelection(false);
  doc.querySelector('#backupSessionList input').checked = true;
  password(); await controller.exportFullBackup();
  assert.deepEqual(requests[0].body, { password: 'password', save_dir: '/saved', categories: ['sessions', 'ssh_keys', 'preferences'], sessions: ['<host>'], ssh_keys: ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'] });
  doc.querySelector('[data-backup-category="sessions"]').checked = false;
  doc.querySelector('[data-backup-category="ssh_keys"]').checked = false;
  password(); await controller.exportFullBackup();
  assert.deepEqual(requests[1].body?.categories, ['preferences']);
  assert.deepEqual(requests[1].body?.sessions, []);
  assert.deepEqual(requests[1].body?.ssh_keys, []);
  doc.querySelector('[data-backup-category="preferences"]').checked = false;
  password(); await controller.exportFullBackup();
  assert.equal(requests.length, 2);
  assert.match(doc.getElementById('fullBackupStatus').textContent, /Select something/);
});

test('failed or stale selection loading cannot export', async () => {
  let finish!: () => void;
  const { doc, requests, controller, password } = setup(() => new Promise(resolve => { finish = resolve; }));
  const loading = controller.loadBackupSelection(); password(); await controller.exportFullBackup();
  assert.equal(requests.length, 0);
  controller.closeFullBackup(); finish(); await loading;
  assert.equal(doc.querySelectorAll('#backupSessionList input').length, 0);
  password(); await controller.exportFullBackup(); assert.equal(requests.length, 0);
});

test('key loading errors block export rather than silently dropping keys', async () => {
  const { doc, requests, controller, password } = setup(async () => {}, async () => ({ success: false, error: 'vault locked' }));
  await controller.loadBackupSelection();
  assert.match(doc.getElementById('fullBackupStatus').textContent, /vault locked/);
  password(); await controller.exportFullBackup(); assert.equal(requests.length, 0);
});

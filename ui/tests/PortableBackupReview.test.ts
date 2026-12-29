import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { renderPortableBackupReview } from '#core';
import type { PortableCategoryChoice } from '#core';
import { pageDocument } from './support/page.ts';

type MergeChoice = Extract<PortableCategoryChoice, { action: 'merge' }>;
type OrdersChoice = Extract<PortableCategoryChoice, { action: 'set_orders' }>;

test('portable review requires group and individual conflict decisions', () => {
  const dom = new JSDOM('<div id="review"></div>');
  const root = pageDocument(dom).getElementById('review');
  const review = renderPortableBackupReview(root, [
    { name: 'sessions', included: true, items: [
      { name: '<img src=x>', kind: 'conflict' }, { name: 'new', kind: 'added' },
    ] },
    { name: 'preferences', included: false, items: [{ name: 'speed', kind: 'destination_only' }] },
  ], (s) => s);
  assert.equal(root.querySelector('img'), null);
  assert.throws(() => review.choices(), /Choose an action/);
  const action = root.querySelector('select[aria-label="Category action: Connections & keys"]');
  action.value = 'merge';
  assert.throws(() => review.choices(), /every conflict/);
  root.querySelector('select[aria-label="Conflict choice: <img src=x>"]').value = 'use_imported';
  assert.deepEqual({ ...(review.choices().sessions as MergeChoice).conflicts }, { '<img src=x>': 'use_imported' });
  assert.equal(review.choices().preferences, undefined);
  action.value = 'replace';
  assert.deepEqual(review.choices().sessions, { action: 'replace' });
});

test('portable review collects explicit ordered unions and rejects duplicates', () => {
  const dom = new JSDOM('<div id="review"></div>');
  const root = pageDocument(dom).getElementById('review');
  const review = renderPortableBackupReview(root, [
    { name: 'transfer_presets', included: true, items: [] },
    { name: 'transfer_preset_order', included: true, items: [{ name: 'order', kind: 'conflict' }],
      orders: [{ name: 'order', current: ['a'], incoming: ['b'] }] },
    { name: 'bookmarks', included: true, items: [] },
    { name: 'bookmark_order', included: true, items: [], orders: [
      { name: 'local', current: ['one'], incoming: ['two'] },
      { name: 'remote', current: [], incoming: [] },
      { name: 'both', current: [], incoming: [] },
    ] },
  ], (s) => s);
  root.querySelector('select[aria-label="Category action: Transfer presets"]').value = 'merge';
  root.querySelector('select[aria-label="Category action: Bookmarks & workspaces"]').value = 'merge';
  const preset = root.querySelector('textarea[aria-label="Merged order, one exact item name per line: order"]');
  preset.value = 'a\na';
  assert.throws(() => review.choices(), /duplicate/);
  preset.value = 'b\na';
  root.querySelector('textarea[aria-label="Merged order, one exact item name per line: local"]').value = 'two\none';
  const choices = review.choices();
  assert.deepEqual(choices.transfer_preset_order, { action: 'set_order', items: ['b', 'a'] });
  assert.deepEqual({ ...(choices.bookmark_order as OrdersChoice).items }, { local: ['two', 'one'], remote: [], both: [] });
});

test('portable import ties review to the file and revision and rejects stale attempts', async () => {
  const { createPortableBackupImport } = await import('#core');
  const dom = new JSDOM('<div id="review"></div>');
  const root = pageDocument(dom).getElementById('review');
  const requests: { path: string; body: any }[] = [];
  const controller = createPortableBackupImport({ container: root, t: (s) => s,
    apiPost: async (path, body): Promise<any> => {
      requests.push({ path, body });
      if (path.endsWith('/review')) return { success: true, revision: 'revision', categories: [
        { name: 'sessions', included: true, items: [{ name: 'saved', kind: 'conflict' }] },
      ] };
      return { success: true };
    },
  });
  await controller.review('file', 'password');
  root.querySelector('select[aria-label="Category action: Connections & keys"]').value = 'merge';
  root.querySelector('select[aria-label="Conflict choice: saved"]').value = 'keep_existing';
  const affected = await controller.commit('file', 'password');
  assert.deepEqual(affected, []);
  assert.equal(requests[1].path, '/api/backup/commit');
  assert.equal(requests[1].body.revision, 'revision');
  assert.equal(requests[1].body.choices.sessions.conflicts.saved, 'keep_existing');
  await assert.rejects(controller.commit('file', 'password'), /Read the backup again/);
  await controller.review('file', 'password');
  await assert.rejects(controller.commit('different', 'password'), /Read the backup again/);
  assert.equal(requests.filter((r) => r.path.endsWith('/commit')).length, 1);
});

test('a cancelled in-flight review cannot resurrect stale choices', async () => {
  const { createPortableBackupImport } = await import('#core');
  const root = new JSDOM('<div></div>').window.document.querySelector('div')!;
  let resolve!: (reply: any) => void;
  const controller = createPortableBackupImport({ container: root, t: (s) => s,
    apiPost: () => new Promise((r) => { resolve = r; }),
  });
  const pending = controller.review('file', 'password');
  controller.clear();
  resolve({ success: true, revision: 'old', categories: [] });
  await assert.rejects(pending, /cancelled/);
  await assert.rejects(controller.commit('file', 'password'), /Read the backup again/);
  assert.equal(root.children.length, 0);
});

test('custom command merges accept an explicit combined order', () => {
  const dom = new JSDOM('<div id="review"></div>');
  const root = pageDocument(dom).getElementById('review');
  const review = renderPortableBackupReview(root, [
    { name: 'custom_commands', included: true, items: [] },
    { name: 'custom_command_order', included: true, items: [{ name: 'order', kind: 'conflict' }],
      orders: [{ name: 'order', current: ['command:one'], incoming: ['command:two'] }],
    },
  ], (s) => s);
  root.querySelector('select[aria-label="Category action: Custom commands"]').value = 'merge';
  root.querySelector('textarea').value = 'command:two\ncommand:one';
  assert.deepEqual(review.choices().custom_command_order, { action: 'set_order', items: ['command:two', 'command:one'] });
});

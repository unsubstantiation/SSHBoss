import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { createActionCenter } from '#core';
import { pageDocument } from './support/page.ts';

function fixture() {
  const dom = new JSDOM(`<!doctype html><body>
    <button id="launch">Launch</button>
    <nav class="menu-bar">
      <div class="menu-group"><button class="menu-item">Tabs</button><div class="menu-dropdown">
        <div class="menu-section-title">Sessions</div>
        <button id="session" role="menuitem">New session <span class="shortcut">Ctrl+N</span></button>
        <button id="hidden" role="menuitem" hidden>Hidden action</button>
      </div></div>
      <div class="menu-group"><button class="menu-item">Options</button><div class="menu-dropdown">
        <div class="menu-section-title">Security</div><button id="backup" role="menuitem">Full backup</button>
        <button role="menuitem" disabled>Unavailable</button>
      </div></div>
    </nav>
    <div id="actionCenterModal"><input id="actionCenterSearch"><div id="actionCenterFilters"></div>
      <div id="actionCenterResults"></div><div id="actionCenterStatus"></div></div>
  </body>`, { pretendToBeVisual: true });
  const doc = pageDocument(dom);
  const center = createActionCenter({ doc, t: s => s,
    openModal: id => doc.getElementById(id).classList.add('open'),
    closeModal: id => doc.getElementById(id).classList.remove('open'), closeMenus() {} });
  return { dom, doc, center };
}

test('action center searches and groups live menu actions, and delegates the original action', () => {
  const { dom, doc, center } = fixture();
  let calls = 0;
  doc.getElementById('backup').addEventListener('click', () => calls++);
  doc.getElementById('launch').focus();
  center.openActionCenter();
  assert.equal(doc.activeElement.id, 'actionCenterSearch');
  assert.match(doc.getElementById('actionCenterResults').textContent, /Tabs · Sessions/);
  assert.doesNotMatch(doc.getElementById('actionCenterResults').textContent, /Hidden action|Unavailable/);
  const input = doc.getElementById('actionCenterSearch');
  input.value = 'security backup';
  input.dispatchEvent(new dom.window.Event('input'));
  assert.equal(doc.querySelectorAll('.action-center-action').length, 1);
  input.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  assert.equal(calls, 1);
  assert.equal(doc.activeElement.id, 'launch');
  assert.equal(doc.getElementById('actionCenterModal').classList.contains('open'), false);
  dom.window.close();
});

test('category filters and capability changes never invoke a newly hidden action', () => {
  const { dom, doc, center } = fixture();
  let calls = 0;
  doc.getElementById('backup').addEventListener('click', () => calls++);
  center.openActionCenter();
  [...doc.querySelectorAll('.action-center-filter')].find(node => node.textContent === 'Options')!.click();
  assert.deepEqual([...doc.querySelectorAll('.action-center-action')].map(node => node.textContent), ['Full backup']);
  const action = doc.querySelector('.action-center-action');
  doc.getElementById('backup').hidden = true;
  action.click();
  assert.equal(calls, 0);
  assert.equal(doc.getElementById('actionCenterStatus').textContent, 'No matching actions.');
  center.closeActionCenter();
  dom.window.close();
});

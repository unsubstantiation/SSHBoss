import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';

const appBundle = readFileSync(new URL('../dist/sshboss-app.iife.js', import.meta.url), 'utf8');
const css = readFileSync(new URL('../web/theme.css', import.meta.url), 'utf8');
const plumbing = appBundle.slice(appBundle.indexOf('  function updateDialogViewport()'), appBundle.indexOf('  var { openActionCenter'));

test('dialogs follow the visual viewport and stack in opening order', () => {
  const dom = new JSDOM('<div id="child" class="modal-overlay"></div><div id="parent" class="modal-overlay"></div>', {runScripts:'outside-only', pretendToBeVisual:true});
  const { window } = dom;
  const listeners: Record<string, () => void> = {};
  const viewport = { width: 390, height: 420, offsetLeft: 3, offsetTop: 20, addEventListener: (name: string, fn: () => void) => { listeners[name] = fn; } };
  Object.defineProperty(window, 'visualViewport', { value: viewport });
  window.$ = (id: string) => window.document.getElementById(id);
  window.eval(plumbing + '\nwindow.testOpenModal = openModal; window.testCloseModal = closeModal;');
  assert.equal(window.document.documentElement.style.getPropertyValue('--dialog-viewport-height'), '420px');
  viewport.height = 310;
  listeners.resize();
  assert.equal(window.document.documentElement.style.getPropertyValue('--dialog-viewport-height'), '310px');
  window.testOpenModal('parent');
  window.testOpenModal('child');
  assert.ok(Number(window.$('child').style.zIndex) > Number(window.$('parent').style.zIndex));
  window.testCloseModal('child');
  window.testOpenModal('child');
  assert.ok(Number(window.$('child').style.zIndex) > Number(window.$('parent').style.zIndex));
  dom.window.close();
});

test('narrow dialog boxes, footers and vault gate are constrained and scrollable', () => {
  assert.match(css, /\.modal-overlay:not\(#terminalModal\) > \.modal-box\s*\{[^}]*max-width:\s*100%\s*!important;[^}]*max-height:\s*100%/s);
  assert.match(css, /\.modal-footer\s*\{\s*flex-wrap:\s*wrap;\s*max-height:\s*40%;\s*overflow:\s*auto;/);
  assert.match(css, /#vaultGate \.vault-card\s*\{\s*max-height:\s*100%;\s*overflow:\s*auto;/);
  assert.match(css, /height:\s*var\(--dialog-viewport-height,\s*100vh\)/);
});

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';
import type * as SSHBossEditor from '../src/editor.ts';
import { pageDocument } from './support/page.ts';

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const editorBundlePath = path.resolve(testsDir, '..', 'dist', 'sshboss-editor.iife.js');

type EditorDom = { window: { SSHBossEditor: typeof SSHBossEditor } } & JSDOM;

function createEditorWindow() {
  const dom = new JSDOM('<!doctype html><body><div id="host"></div></body>', {
    url: 'http://127.0.0.1:8080/',
    runScripts: 'outside-only',
    pretendToBeVisual: true,
  });
  dom.window.Range.prototype.getClientRects = () => [] as unknown as DOMRectList;
  dom.window.Range.prototype.getBoundingClientRect = () => ({
    left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0,
  }) as DOMRect;
  const code = fs.readFileSync(editorBundlePath, 'utf8');
  dom.window.eval(code + '; window.SSHBossEditor = SSHBossEditor;');
  return dom as EditorDom;
}

test('SSHBossEditor mounts, reports initial cursor, jumps to lines, and opens Go-to-line / Search panels', async () => {
  const dom = createEditorWindow();
  const host = pageDocument(dom).getElementById('host');
  const cursorEvents: SSHBossEditor.CursorPosition[] = [];
  const docChanges: string[] = [];

  const editor = dom.window.SSHBossEditor.mount(host, {
    value: 'alpha\nbeta\ngamma\ndelta\nepsilon',
    readOnly: false,
    languagePath: '/srv/app/config.rs',
    onDocChange: text => docChanges.push(text),
    onCursorChange: pos => cursorEvents.push(pos),
  });

  assert.equal(editor.readOnly, false);
  assert.deepEqual({ ...editor.getCursor() }, { line: 1, column: 1 });
  assert.ok(cursorEvents.length >= 1);
  assert.deepEqual({ ...cursorEvents[0] }, { line: 1, column: 1 });

  editor.goToLine(4);
  assert.deepEqual({ ...editor.getCursor() }, { line: 4, column: 1 });
  assert.deepEqual({ ...cursorEvents[cursorEvents.length - 1] }, { line: 4, column: 1 });

  // Out-of-range line numbers clamp cleanly to the last line.
  editor.goToLine(999);
  assert.deepEqual({ ...editor.getCursor() }, { line: 5, column: 1 });

  // Calling goToLine() with no argument opens CodeMirror's Go-to-line panel.
  editor.goToLine();
  const gotoDialog = host.querySelector('.cm-goto-line');
  assert.ok(gotoDialog, 'expected .cm-goto-line panel to open');
  const lineInput = gotoDialog.querySelector('input[name="line"]');
  assert.ok(lineInput, 'expected line input inside .cm-goto-line');
  lineInput.value = '2:2';
  gotoDialog.querySelector('form').dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.deepEqual({ ...editor.getCursor() }, { line: 2, column: 3 });

  // openSearch() opens CodeMirror's Find / Replace panel.
  editor.openSearch();
  assert.ok(host.querySelector('.cm-search'), 'expected .cm-search panel to open');

  editor.setValue('one\ntwo');
  assert.equal(editor.getValue(), 'one\ntwo');
  assert.equal(docChanges[docChanges.length - 1], 'one\ntwo');

  editor.destroy();
  dom.window.close();
});

test('completion suggests document words locally and stays disabled in read-only mode', async () => {
  const dom = createEditorWindow();
  const host = pageDocument(dom).getElementById('host');
  let requests = 0;
  dom.window.fetch = () => { requests++; throw new Error('unexpected network request'); };
  const editor = dom.window.SSHBossEditor.mount(host, {
    value: 'unusualIdentifier\nunus', languagePath: 'plain.txt',
  });
  editor.goToLine(2);
  const content = host.querySelector('.cm-content');
  content.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'End', bubbles: true }));
  content.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: ' ', code: 'Space', ctrlKey: true, bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 250));
  assert.match(host.querySelector('.cm-tooltip-autocomplete')?.textContent || '', /unusualIdentifier/);
  assert.equal(requests, 0);
  editor.destroy();
  const readOnly = dom.window.SSHBossEditor.mount(host, { value: 'unusualIdentifier\nunus', readOnly: true });
  readOnly.goToLine(2);
  const roContent = host.querySelector('.cm-content');
  roContent.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: ' ', code: 'Space', ctrlKey: true, bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 250));
  assert.equal(host.querySelector('.cm-tooltip-autocomplete'), null);
  assert.equal(readOnly.getValue(), 'unusualIdentifier\nunus');
  readOnly.destroy();
  dom.window.close();
});


test('keyboard shortcuts open replace and go-to-line without breaking read-only', () => {
  const dom = createEditorWindow();
  const host = pageDocument(dom).getElementById('host');
  const editor = dom.window.SSHBossEditor.mount(host, { value: 'one two one' });
  const content = host.querySelector('.cm-content');
  content.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'h', ctrlKey: true, bubbles: true }));
  assert.ok(host.querySelector('.cm-search input[name="replace"]'));
  editor.destroy();
  const readOnly = dom.window.SSHBossEditor.mount(host, { value: 'read only', readOnly: true });
  const roContent = host.querySelector('.cm-content');
  roContent.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'g', ctrlKey: true, altKey: true, bubbles: true }));
  assert.ok(host.querySelector('.cm-goto-line'));
  assert.equal(readOnly.getValue(), 'read only');
  readOnly.destroy();
  dom.window.close();
});

test('bundled language completion combines HTML suggestions with document words without network access', async () => {
  const dom = createEditorWindow();
  const host = pageDocument(dom).getElementById('host');
  let requests = 0;
  dom.window.fetch = () => { requests++; throw new Error('unexpected network request'); };
  const editor = dom.window.SSHBossEditor.mount(host, { value: '<di', languagePath: 'index.html' });
  const content = host.querySelector('.cm-content');
  content.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'End', bubbles: true }));
  content.dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: ' ', code: 'Space', ctrlKey: true, bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 250));
  assert.match(host.querySelector('.cm-tooltip-autocomplete')?.textContent || '', /div/);
  assert.equal(requests, 0);
  editor.destroy(); dom.window.close();
});

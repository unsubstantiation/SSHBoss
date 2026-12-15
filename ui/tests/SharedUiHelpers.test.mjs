import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';

import {
  base64ShellCommand,
  base64ToBytes,
  bytesToBase64,
  copyScriptToClipboard,
  copyTextToClipboard,
  createTerminalFontStore,
  decodeUtf16Units,
  downloadBlobBytes,
  entrySortTime,
  errorMessage,
  formatEntryDate,
  globTokenToRegExp,
  installerScriptToolbarState,
  isBrokenEntry,
  isSymlinkEntry,
  matchesWildcardMask,
  normalizeScriptText,
  readFileAsArrayBuffer,
  readFileAsBase64,
  readFileAsText,
  readFileTextWithBom,
  readScriptEditorValue,
  readTerminalFontSize,
  saveTerminalFontSize,
  sideLabel,
  translateReason,
  utf8ToBase64,
  writeScriptEditorValue,
} from '../dist/sshboss-core.mjs';

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * The base64 and text readers use the WebView's `FileReader`; node has none,
 * so the tests lend the jsdom window's reader for the duration of one case.
 */
async function withFileReader(fn) {
  const dom = new JSDOM('<!doctype html><body></body>');
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'FileReader');
  globalThis.FileReader = dom.window.FileReader;
  try {
    await fn(dom.window);
  } finally {
    if (previous) Object.defineProperty(globalThis, 'FileReader', previous);
    else delete globalThis.FileReader;
    dom.window.close();
  }
}

test('binary base64 round-trips small and chunk-spanning payloads', () => {
  assert.equal(bytesToBase64(new Uint8Array([1, 2, 3])), 'AQID');
  assert.deepEqual([...base64ToBytes('AQID')], [1, 2, 3]);

  const large = new Uint8Array(0x4000 * 2 + 17);
  for (let i = 0; i < large.length; i++) large[i] = i & 0xff;
  const encoded = bytesToBase64(large);
  assert.deepEqual([...base64ToBytes(encoded)], [...large]);
  assert.equal(bytesToBase64(new ArrayBuffer(0)), '');
  assert.deepEqual([...base64ToBytes('')], []);
});

test('file readers handle ArrayBuffer, text, dropped base64 and UTF-16 BOM files', async () => {
  await withFileReader(async (win) => {
    const plain = new win.File(['hello'], 'hello.txt');
    assert.equal(new TextDecoder().decode(await readFileAsArrayBuffer(plain)), 'hello');
    assert.equal(await readFileAsText(plain), 'hello');
    assert.equal(await readFileAsBase64(plain), 'aGVsbG8=');

    const utf8 = new Uint8Array([0x61, 0x62, 0xc3, 0xa9]);
    const utf8File = { arrayBuffer: async () => utf8.buffer };
    assert.equal(await readFileTextWithBom(utf8File), 'abé');

    const le = new Uint8Array([0xff, 0xfe, 0x61, 0x00, 0x62, 0x00]);
    assert.equal(await readFileTextWithBom({ arrayBuffer: async () => le.buffer }), 'ab');
    const be = new Uint8Array([0xfe, 0xff, 0x00, 0x61, 0x00, 0x62]);
    assert.equal(await readFileTextWithBom({ arrayBuffer: async () => be.buffer }), 'ab');

    // Hosts without File.arrayBuffer() fall back to File.text(), then FileReader.
    assert.equal(await readFileTextWithBom({ text: async () => 'from-text' }), 'from-text');
    assert.equal(await readFileTextWithBom(plain), 'hello');

    assert.equal(decodeUtf16Units(new Uint8Array([0x61, 0x00]), true), 'a');
    assert.equal(decodeUtf16Units(new Uint8Array([0x00, 0x61]), false), 'a');
  });
});

test('file read failures carry the caller-localized message', async () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'FileReader');
  class FailingFileReader {
    constructor() { this.result = null; this.error = null; }
    readAsArrayBuffer() { this.onerror?.(); }
    readAsText() { this.onerror?.(); }
    readAsDataURL() { this.onerror?.(); }
  }
  globalThis.FileReader = FailingFileReader;
  try {
    const file = { name: 'broken.bin' };
    await assert.rejects(
      readFileAsArrayBuffer(file, 'Datei konnte nicht gelesen werden.'),
      /Datei konnte nicht gelesen werden\./,
    );
    await assert.rejects(readFileAsArrayBuffer(file), /The file could not be read\./);
    await assert.rejects(readFileAsText(file), /The file could not be read\./);
    await assert.rejects(readFileAsBase64(file), /The file could not be read\./);
    await assert.rejects(readFileTextWithBom(file), /The file could not be read\./);
  } finally {
    if (previous) Object.defineProperty(globalThis, 'FileReader', previous);
    else delete globalThis.FileReader;
  }
});

test('downloadBlobBytes clicks a temporary link and revokes its object URL', async () => {
  const dom = new JSDOM('<!doctype html><body></body>');
  const doc = dom.window.document;
  const created = [];
  const revoked = [];
  dom.window.URL.createObjectURL = (blob) => {
    created.push(blob);
    return 'blob:download-test';
  };
  dom.window.URL.revokeObjectURL = (url) => revoked.push(url);
  let clicked = null;
  const originalClick = dom.window.HTMLAnchorElement.prototype.click;
  dom.window.HTMLAnchorElement.prototype.click = function click() {
    clicked = { href: this.href, download: this.download };
  };
  try {
    const bytes = new Uint8Array([9, 8, 7]);
    downloadBlobBytes(bytes, 'archive.bin', doc);
    bytes.fill(0);
    assert.equal(created.length, 1);
    assert.equal(created[0].size, 3);
    assert.equal(clicked.download, 'archive.bin');
    assert.match(clicked.href, /blob:download-test/);
    assert.equal(doc.querySelectorAll('a').length, 0, 'the temporary link is removed');
    await new Promise((resolve) => setTimeout(resolve, 1100));
    assert.deepEqual(revoked, ['blob:download-test']);
  } finally {
    dom.window.HTMLAnchorElement.prototype.click = originalClick;
    dom.window.close();
  }
});

test('installer script helpers normalize newlines and encode UTF-8', () => {
  assert.equal(normalizeScriptText('a\r\nb\rc'), 'a\nb\nc');
  assert.equal(normalizeScriptText(null), '');
  assert.equal(utf8ToBase64('echo été\r\n'), Buffer.from('echo été\n', 'utf8').toString('base64'));
  assert.equal(base64ShellCommand('echo hi'), "printf %s 'ZWNobyBoaQ==' | base64 -d | bash");
  assert.equal(
    base64ShellCommand('echo hi', (text) => `ENC(${text})`),
    "printf %s 'ENC(echo hi)' | base64 -d | bash",
  );

  const el = { value: '', textContent: null };
  writeScriptEditorValue(el, 'one\r\ntwo');
  assert.equal(el.value, 'one\ntwo');
  assert.equal(el.textContent, 'one\ntwo');
  assert.equal(readScriptEditorValue(el), 'one\ntwo');
  assert.equal(readScriptEditorValue({ value: undefined, textContent: 'from-text\r\n' }), 'from-text\n');
  assert.equal(readScriptEditorValue(null), '');
  writeScriptEditorValue(null, 'ignored');
});

test('installer script toolbar state is one rule for Mosh, RDP and Preferences', () => {
  const t = (key) => `T(${key})`;
  const meta = { savedScript: 'default\n', defaultScript: 'default\n', isCustom: false };

  const blank = installerScriptToolbarState('', meta, t);
  assert.deepEqual(blank, { message: '', saveDisabled: true, resetDisabled: false });

  const unchanged = installerScriptToolbarState('default\n', meta, t);
  assert.equal(unchanged.message, 'T(Default script)');
  assert.equal(unchanged.saveDisabled, true);
  assert.equal(unchanged.resetDisabled, true);

  const edited = installerScriptToolbarState('edited\n', meta, t);
  assert.equal(edited.message, 'T(Edited (unsaved))');
  assert.equal(edited.saveDisabled, false);
  assert.equal(edited.resetDisabled, false);

  const custom = installerScriptToolbarState('custom\n', {
    savedScript: 'custom\n',
    defaultScript: 'default\n',
    isCustom: true,
  }, t);
  assert.equal(custom.message, 'T(Custom saved script)');
  // A saved custom script keeps Save enabled so the user can re-save after
  // reverting to it, while Reset to default stays available to remove it.
  assert.equal(custom.saveDisabled, false);
  assert.equal(custom.resetDisabled, false);

  const customEdited = installerScriptToolbarState('changed\n', {
    savedScript: 'custom\n',
    defaultScript: 'default\n',
    isCustom: true,
  }, t);
  assert.equal(customEdited.message, 'T(Edited (unsaved))');
  assert.equal(customEdited.saveDisabled, false);

  const combined = installerScriptToolbarState('a\n\nb\n', {
    savedScript: 'a\n\nb\n',
    defaultScript: 'a\n\nb\n',
    isCustom: false,
    combined: true,
  }, t);
  assert.equal(
    combined.message,
    'T(Combined X2Go + XFCE preview (untick XFCE or use Preferences to save separately))',
  );
  assert.equal(combined.saveDisabled, true);

  const emptyDefault = installerScriptToolbarState('', { savedScript: '', defaultScript: '', isCustom: false }, t);
  assert.equal(emptyDefault.resetDisabled, true);
});

test('copyScriptToClipboard reports missing, copied and failed copies', async () => {
  const notices = [];
  const toast = (message, isError) => notices.push({ message, isError: !!isError });
  const t = (key) => key;

  await copyScriptToClipboard('', { toast, t });
  assert.deepEqual(notices.pop(), { message: 'No script to copy.', isError: true });

  const dom = new JSDOM('<!doctype html><body></body>');
  dom.window.navigator.clipboard = { writeText: async () => {} };
  await copyScriptToClipboard('echo hi', { toast, t, doc: dom.window.document });
  await tick();
  assert.deepEqual(notices.pop(), { message: 'Script copied to clipboard.', isError: false });

  dom.window.navigator.clipboard = { writeText: async () => { throw new Error('denied'); } };
  dom.window.document.execCommand = (command) => command === 'copy';
  await copyScriptToClipboard('echo hi', { toast, t, doc: dom.window.document });
  await tick();
  assert.equal(notices.pop().message, 'Script copied to clipboard.');

  dom.window.document.execCommand = () => false;
  await copyScriptToClipboard('echo hi', { toast, t, doc: dom.window.document });
  await tick();
  assert.deepEqual(notices.pop(), {
    message: 'Copy failed — select the script manually.',
    isError: true,
  });
  dom.window.close();
});

test('copyTextToClipboard tries native IPC, then the WebView clipboard, then execCommand', async () => {
  const dom = new JSDOM('<!doctype html><body></body>');
  const win = dom.window;
  const nativeWrites = [];
  win.__TAURI_INTERNALS__ = {
    invoke: async (cmd, args) => {
      if (cmd === 'sshboss_write_clipboard') {
        nativeWrites.push(args.text);
        return { success: true };
      }
      return { success: false };
    },
  };

  assert.equal(await copyTextToClipboard('', win), false);

  // Native IPC succeeds even though the WebView clipboard throws.
  const webWrites = [];
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (text) => { webWrites.push(text); throw new Error('denied'); } },
  });
  assert.equal(await copyTextToClipboard('native text', win), true);
  assert.deepEqual(nativeWrites, ['native text']);
  assert.deepEqual(webWrites, ['native text']);

  // Without native success, the WebView clipboard result decides.
  win.__TAURI_INTERNALS__ = undefined;
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (text) => { webWrites.push(text); } },
  });
  assert.equal(await copyTextToClipboard('web text', win), true);
  assert.equal(webWrites.at(-1), 'web text');

  // Both fail: the temporary textarea copy runs and reports the command result.
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async () => { throw new Error('denied'); } },
  });
  let selected = null;
  win.document.execCommand = (command) => {
    selected = command === 'copy' ? win.document.activeElement.value : null;
    return true;
  };
  assert.equal(await copyTextToClipboard('fallback text', win), true);
  assert.equal(selected, 'fallback text');
  assert.equal(win.document.querySelectorAll('textarea').length, 0);

  win.document.execCommand = () => false;
  assert.equal(await copyTextToClipboard('fallback text', win), false);

  // Background clipboard sync opts out of the focus-stealing textarea fallback.
  let fallbackAttempted = false;
  win.document.execCommand = () => { fallbackAttempted = true; return true; };
  assert.equal(
    await copyTextToClipboard('sync text', win, { textareaFallback: false }),
    false,
  );
  assert.equal(fallbackAttempted, false);
  dom.window.close();
});

test('message helpers label sides, translate sync reasons and keep diagnostics', () => {
  const t = (key, params) => {
    if (params) return `${key}|${JSON.stringify(params)}`;
    return `T(${key})`;
  };
  assert.equal(sideLabel('local', t), 'T(Local)');
  assert.equal(sideLabel('remote', t), 'T(Remote)');
  assert.equal(translateReason('the sizes differ', t), 'T(the sizes differ)');
  assert.equal(
    translateReason('the sizes differ (10 against 20 bytes)', t),
    '{reason} ({source} against {target} bytes)|{"reason":"T(the sizes differ)","source":"10","target":"20"}',
  );
  assert.equal(translateReason(null, t), 'T()');

  const raw = (key) => key;
  assert.equal(errorMessage('', 'Fallback', raw), 'Fallback');
  assert.equal(errorMessage('Fallback', 'Fallback', raw), 'Fallback');
  assert.equal(errorMessage('Server said no', 'Fallback', raw), 'Fallback\nServer said no');
  const catalogued = (key) => (key === 'Server said no' ? 'Server lehnte ab' : key);
  assert.equal(errorMessage('Server said no', 'Fallback', catalogued), 'Fallback\nServer lehnte ab');
});

test('entry helpers classify links and order by modification time', () => {
  assert.equal(isSymlinkEntry({ is_symlink: true }), true);
  assert.equal(isSymlinkEntry({ is_link: true }), true);
  assert.equal(isSymlinkEntry({ is_dir: true }), false);
  assert.equal(isSymlinkEntry(null), false);
  assert.equal(isBrokenEntry({ broken_link: true }), true);
  assert.equal(isBrokenEntry({ is_broken: true }), true);
  assert.equal(isBrokenEntry({}), false);

  assert.equal(formatEntryDate({ date: '2026-01-02' }), '2026-01-02');
  assert.equal(formatEntryDate({ mtime: 1700000000 }, 'en-US'), new Date(1700000000 * 1000).toLocaleString('en-US'));
  assert.equal(formatEntryDate({}), '');
  assert.equal(formatEntryDate(null), '');

  assert.equal(entrySortTime({ mtime: 5 }), 5000);
  assert.equal(entrySortTime({ date: '2026-01-02T00:00:00Z' }), Date.parse('2026-01-02T00:00:00Z'));
  assert.equal(entrySortTime({ date: 'not a date' }), 0);
  assert.equal(entrySortTime({}), 0);
  assert.equal(entrySortTime(null), 0);
});

test('mask helpers match globs, exclude tokens and directory-only tokens', () => {
  assert.equal(globTokenToRegExp('*.log').test('app.log'), true);
  assert.equal(globTokenToRegExp('*.log').test('app.LOG'), true);
  assert.equal(globTokenToRegExp('file?.txt').test('file1.txt'), true);
  assert.equal(globTokenToRegExp('a+b.txt').test('a+b.txt'), true);
  assert.equal(globTokenToRegExp('a+b.txt').test('aab.txt'), false);

  assert.equal(matchesWildcardMask('', 'a.txt', false), false);
  assert.equal(matchesWildcardMask('*.txt', 'a.txt', false), true);
  assert.equal(matchesWildcardMask('*.txt', 'a.log', false), false);
  assert.equal(matchesWildcardMask('*.txt|secret*', 'secret.txt', false), false);
  assert.equal(matchesWildcardMask('*.txt|secret*', 'public.txt', false), true);
  assert.equal(matchesWildcardMask('build/', 'build', false), false);
  assert.equal(matchesWildcardMask('build/', 'build', true), true);
  assert.equal(matchesWildcardMask('*', 'anything', false), true);
  assert.equal(matchesWildcardMask('*.*', 'anything', false), true);
});

test('terminal font store clamps, persists and remembers without storage', () => {
  const store = createTerminalFontStore();
  const map = new Map();
  const storage = {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => { map.set(key, value); },
  };

  assert.equal(readTerminalFontSize(store, storage), 11);
  assert.equal(saveTerminalFontSize(store, 14.4, storage), 14);
  assert.equal(map.get('sshboss-terminal-font-size'), '14');
  assert.equal(readTerminalFontSize(store, storage), 14);

  map.set('sshboss-terminal-font-size', '99');
  assert.equal(readTerminalFontSize(store, storage), 32);
  map.set('sshboss-terminal-font-size', '1');
  assert.equal(readTerminalFontSize(store, storage), 8);
  map.set('sshboss-terminal-font-size', 'not-a-number');
  assert.equal(readTerminalFontSize(store, storage), 8, 'falls back to the remembered size');

  assert.equal(saveTerminalFontSize(store, Number.NaN, storage), null);
  assert.equal(store.remembered, 8);

  const locked = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } };
  const noStorageStore = createTerminalFontStore();
  assert.equal(readTerminalFontSize(noStorageStore, locked, 13), 13);
  assert.equal(saveTerminalFontSize(noStorageStore, 20, locked), 20);
  assert.equal(readTerminalFontSize(noStorageStore, locked, 13), 20);
});

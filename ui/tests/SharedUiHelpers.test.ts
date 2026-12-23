import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import type { DOMWindow } from 'jsdom';

import {
  activateTabPane,
  base64ShellCommand,
  checkedCheckboxData,
  base64ToBytes,
  bytesToBase64,
  copyScriptToClipboard,
  copyTextToClipboard,
  createTerminalFontStore,
  decodeBoundedBase64,
  decodeUtf16Units,
  downloadBlobBytes,
  entrySortTime,
  errorMessage,
  formatEntryDate,
  formatUtcTimestamp,
  hostClipboard,
  hostConfirm,
  hostDocument,
  hostPrompt,
  hostWindow,
  installerScriptToolbarState,
  isBrokenEntry,
  isSymlinkEntry,
  normalizeScriptText,
  optionalHostDocument,
  readFileAsArrayBuffer,
  readFileAsBase64,
  readFileAsText,
  readFileTextWithBom,
  readScriptEditorValue,
  readTerminalFontSize,
  saveTerminalFontSize,
  sendAcceptingRisks,
  setCheckboxesChecked,
  sideLabel,
  transferRiskMessage,
  thrownMessage,
  translateReason,
  requestInstallerScriptSave,
  utf8ToBase64,
  writeClipboardText,
  writeScriptEditorValue,
} from '#core';
import type { ClipboardWriterLike, TransferRiskApprovals, TransferRiskFlags } from '#core';
import { nodeGlobals } from './support/page.ts';

interface Notice { message: string; isError?: boolean }

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * The base64 and text readers use the WebView's `FileReader`; node has none,
 * so the tests lend the jsdom window's reader for the duration of one case.
 */
async function withFileReader(fn: (win: DOMWindow) => Promise<void>) {
  const dom = new JSDOM('<!doctype html><body></body>');
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'FileReader');
  globalThis.FileReader = dom.window.FileReader;
  try {
    await fn(dom.window);
  } finally {
    if (previous) Object.defineProperty(globalThis, 'FileReader', previous);
    else delete nodeGlobals.FileReader;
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
    const utf8File = { arrayBuffer: async () => utf8.buffer } as unknown as Blob;
    assert.equal(await readFileTextWithBom(utf8File), 'abé');

    const le = new Uint8Array([0xff, 0xfe, 0x61, 0x00, 0x62, 0x00]);
    assert.equal(await readFileTextWithBom({ arrayBuffer: async () => le.buffer } as unknown as Blob), 'ab');
    const be = new Uint8Array([0xfe, 0xff, 0x00, 0x61, 0x00, 0x62]);
    assert.equal(await readFileTextWithBom({ arrayBuffer: async () => be.buffer } as unknown as Blob), 'ab');

    // Hosts without File.arrayBuffer() fall back to File.text(), then FileReader.
    assert.equal(await readFileTextWithBom({ text: async () => 'from-text' } as unknown as Blob), 'from-text');
    assert.equal(await readFileTextWithBom(plain), 'hello');

    assert.equal(decodeUtf16Units(new Uint8Array([0x61, 0x00]), true), 'a');
    assert.equal(decodeUtf16Units(new Uint8Array([0x00, 0x61]), false), 'a');
  });
});

test('file read failures carry the caller-localized message', async () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'FileReader');
  class FailingFileReader extends EventTarget {
    result = null;
    error = null;
    set onload(_handler: unknown) { throw new Error('FileReader load must use addEventListener'); }
    set onerror(_handler: unknown) { throw new Error('FileReader error must use addEventListener'); }
    readAsArrayBuffer() { this.dispatchEvent(new Event('error')); }
    readAsText() { this.dispatchEvent(new Event('error')); }
    readAsDataURL() { this.dispatchEvent(new Event('error')); }
  }
  nodeGlobals.FileReader = FailingFileReader;
  try {
    const file = { name: 'broken.bin' } as unknown as Blob;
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
    else delete nodeGlobals.FileReader;
  }
});

test('downloadBlobBytes clicks a temporary link and revokes its object URL', async () => {
  const dom = new JSDOM('<!doctype html><body></body>');
  const doc = dom.window.document;
  const created: Blob[] = [];
  const revoked: string[] = [];
  dom.window.URL.createObjectURL = (blob: Blob) => {
    created.push(blob);
    return 'blob:download-test';
  };
  dom.window.URL.revokeObjectURL = (url) => revoked.push(url);
  let clicked: { href: string; download: string } | undefined;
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
    assert.equal(clicked?.download, 'archive.bin');
    assert.match(clicked?.href ?? '', /blob:download-test/);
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

test('installer script save validation, normalization and failures are shared by Mosh and Remote Desktop', async () => {
  const notices: Notice[] = [];
  const deps = {
    t: (key: string, params?: Record<string, unknown>) => params ? `${key} ${JSON.stringify(params)}` : key,
    errorMessage: (error: unknown, fallback: string) => error ? `${fallback}: ${error}` : fallback,
    toast: (message: string, isError?: boolean) => notices.push({ message, isError }),
  };
  let calls = 0;
  const invalid = await requestInstallerScriptSave('  \0bad', async () => {
    calls++;
    return { success: true };
  }, deps);
  assert.equal(invalid, null);
  assert.equal(calls, 0);
  assert.deepEqual(notices.at(-1), { message: 'Installer script must not be empty.', isError: true });

  const saved = await requestInstallerScriptSave('echo hi\r\n', async () => {
    calls++;
    return { success: true, install_script: 'echo server\r\n', default_install_script: 'echo default', is_custom: true };
  }, deps);
  assert.equal(calls, 1);
  assert.equal(saved?.script, 'echo server\n');
  assert.equal(saved?.data.default_install_script, 'echo default');
  assert.equal(notices.length, 1, 'success notices remain the dialog callers’ responsibility');

  const rejected = await requestInstallerScriptSave('echo hi', async () => ({ success: false, error: 'disk full' }), deps);
  assert.equal(rejected, null);
  assert.deepEqual(notices.at(-1), {
    message: 'Cannot store the custom installer script.: disk full', isError: true,
  });
  const unavailable = await requestInstallerScriptSave('echo hi', async () => { throw new Error('offline'); }, deps);
  assert.equal(unavailable, null);
  assert.deepEqual(notices.at(-1), {
    message: 'Cannot reach the SSHBoss backend: {error} {"error":"Error: offline"}', isError: true,
  });
});

test('thrownMessage shares readable Error and message-property formatting', () => {
  assert.equal(thrownMessage(new Error('offline')), 'offline');
  assert.equal(thrownMessage({ message: 'server failed' }), 'server failed');
  assert.equal(thrownMessage({ message: 0 }), '0');
  assert.equal(thrownMessage('plain failure'), 'plain failure');
});

test('installer script toolbar state is one rule for Mosh, RDP and Preferences', () => {
  const t = (key: string) => `T(${key})`;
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
  const notices: Notice[] = [];
  const toast = (message: string, isError?: boolean) => notices.push({ message, isError: !!isError });
  const t = (key: string) => key;

  await copyScriptToClipboard('', { toast, t });
  assert.deepEqual(notices.pop(), { message: 'No script to copy.', isError: true });

  const dom = new JSDOM('<!doctype html><body></body>');
  const { navigator }: { navigator: { clipboard?: ClipboardWriterLike } } = dom.window;
  navigator.clipboard = { writeText: async () => {} };
  await copyScriptToClipboard('echo hi', { toast, t, doc: dom.window.document });
  await tick();
  assert.deepEqual(notices.pop(), { message: 'Script copied to clipboard.', isError: false });

  navigator.clipboard = { writeText: async () => { throw new Error('denied'); } };
  dom.window.document.execCommand = (command) => command === 'copy';
  await copyScriptToClipboard('echo hi', { toast, t, doc: dom.window.document });
  await tick();
  assert.equal(notices.pop()?.message, 'Script copied to clipboard.');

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
  const nativeWrites: string[] = [];
  win.__TAURI_INTERNALS__ = {
    invoke: async (cmd: string, args: { text: string }) => {
      if (cmd === 'sshboss_write_clipboard') {
        nativeWrites.push(args.text);
        return { success: true };
      }
      return { success: false };
    },
  };

  assert.equal(await copyTextToClipboard('', win), false);

  // Native IPC succeeds even though the WebView clipboard throws.
  const webWrites: string[] = [];
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (text: string) => { webWrites.push(text); throw new Error('denied'); } },
  });
  assert.equal(await copyTextToClipboard('native text', win), true);
  assert.deepEqual(nativeWrites, ['native text']);
  assert.deepEqual(webWrites, ['native text']);

  // Without native success, the WebView clipboard result decides.
  win.__TAURI_INTERNALS__ = undefined;
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async (text: string) => { webWrites.push(text); } },
  });
  assert.equal(await copyTextToClipboard('web text', win), true);
  assert.equal(webWrites.at(-1), 'web text');

  // Both fail: the temporary textarea copy runs and reports the command result.
  Object.defineProperty(win.navigator, 'clipboard', {
    configurable: true,
    value: { writeText: async () => { throw new Error('denied'); } },
  });
  let selected: string | null = null;
  win.document.execCommand = (command) => {
    selected = command === 'copy' ? (win.document.activeElement as HTMLTextAreaElement).value : null;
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
  const t = (key: string, params?: Record<string, unknown>) => {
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

  const raw = (key: string) => key;
  assert.equal(errorMessage('', 'Fallback', raw), 'Fallback');
  assert.equal(errorMessage('Fallback', 'Fallback', raw), 'Fallback');
  assert.equal(errorMessage('Server said no', 'Fallback', raw), 'Fallback\nServer said no');
  const catalogued = (key: string) => (key === 'Server said no' ? 'Server lehnte ab' : key);
  assert.equal(errorMessage('Server said no', 'Fallback', catalogued), 'Fallback\nServer lehnte ab');
});

test('UTC timestamps use one compact display format and reject invalid epochs', () => {
  assert.equal(formatUtcTimestamp(0), '1970-01-01 00:00:00');
  assert.equal(formatUtcTimestamp(1700000000), '2023-11-14 22:13:20');
  assert.equal(formatUtcTimestamp(null), '');
  assert.equal(formatUtcTimestamp(Number.NaN), '');
  assert.equal(formatUtcTimestamp(1e100), '');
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

test('terminal font store clamps, persists and remembers without storage', () => {
  const store = createTerminalFontStore();
  const map = new Map<string, string>();
  const storage = {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => { map.set(key, value); },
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

test('host-deps fallbacks honour injected seams and guard missing globals', async () => {
  const { JSDOM: JD } = await import('jsdom');
  const dom = new JD('<!doctype html><body></body>');
  const globals = ['document', 'window', 'confirm', 'prompt'];
  const saved = new Map<string, PropertyDescriptor | undefined>();
  for (const name of globals) {
    saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    delete nodeGlobals[name];
  }
  try {
    // Document: the injected stub wins; only `undefined`/`null` fall through.
    const docStub = dom.window.document.implementation.createHTMLDocument('stub');
    assert.equal(hostDocument(docStub), docStub);
    assert.equal(optionalHostDocument(undefined), undefined, 'no global document, no throw');
    assert.equal(optionalHostDocument(null), undefined);
    nodeGlobals.document = dom.window.document;
    assert.equal(hostDocument(undefined), dom.window.document);
    assert.equal(optionalHostDocument(undefined), dom.window.document);
    delete nodeGlobals.document;

    // Window: same rule, typed per caller.
    const winStub = { marker: true };
    assert.equal(hostWindow(winStub), winStub);
    assert.equal(hostWindow(undefined), undefined, 'no global window, no throw');
    nodeGlobals.window = dom.window;
    assert.equal(hostWindow(undefined), dom.window);
    delete nodeGlobals.window;

    // Confirm: refusing is the answer where no global exists.
    assert.equal(hostConfirm(undefined)('Continue?'), false, 'no global confirm answers false');
    assert.equal(hostConfirm(() => true)('Continue?'), true, 'the injected seam wins');
    let asked = '';
    nodeGlobals.confirm = (message: string) => { asked = message; return true; };
    assert.equal(hostConfirm(undefined)('Continue?'), true);
    assert.equal(asked, 'Continue?');
    assert.equal(hostConfirm(() => false)('Continue?'), false, 'the injected seam beats the global');
    delete nodeGlobals.confirm;

    // Prompt: `null` where absent, and the default is only passed when given.
    assert.equal(hostPrompt(undefined)('Name?', 'x'), null, 'no global prompt answers null');
    assert.equal(hostPrompt(() => 'y')('Name?', 'x'), 'y');
    const calls: unknown[][] = [];
    nodeGlobals.prompt = (...args: unknown[]) => { calls.push(args); return 'z'; };
    assert.equal(hostPrompt(undefined)('Name?'), 'z');
    assert.equal(hostPrompt(undefined)('Name?', 'x'), 'z');
    assert.deepEqual(calls, [['Name?'], ['Name?', 'x']], 'the default is only forwarded when given');
    delete nodeGlobals.prompt;

    // Clipboard: an injected null means "no clipboard" and is honoured.
    const writer = { writeText: async () => {} };
    assert.equal(hostClipboard(writer), writer);
    assert.equal(hostClipboard(null), null);
    assert.equal(hostClipboard(undefined), null, 'no navigator.clipboard falls back to null');
  } finally {
    for (const name of globals) {
      delete nodeGlobals[name];
      const desc = saved.get(name);
      if (desc) Object.defineProperty(globalThis, name, desc);
    }
    dom.window.close();
  }
});

test('sendAcceptingRisks asks each risk once and accumulates approvals', async () => {
  const t = (key: string) => key;

  // One risk: refusal sends no retry and reports cancellation.
  {
    const requests: TransferRiskApprovals[] = [];
    const send = async (approvals: TransferRiskApprovals): Promise<TransferRiskFlags & { success?: boolean }> => {
      requests.push({ ...approvals });
      return approvals.accept_saf_publication_risk ? { success: true } : { saf_publication_risk: true };
    };
    const declined = await sendAcceptingRisks(send, {
      risks: ['saf_publication_risk'], confirm: () => false, t,
    });
    assert.equal(declined.cancelled, true);
    assert.equal(declined.stopped, false);
    assert.equal(requests.length, 1, 'a refusal never retries');

    requests.length = 0;
    const accepted = await sendAcceptingRisks(send, {
      risks: ['saf_publication_risk'], confirm: () => true, t,
    });
    assert.equal(accepted.cancelled, false);
    assert.equal(accepted.result.success, true);
    assert.deepEqual(requests, [{}, { accept_saf_publication_risk: true }]);
  }

  // A retry may reveal the next risk; every request carries the approvals so far.
  {
    const requests: TransferRiskApprovals[] = [];
    const send = async (approvals: TransferRiskApprovals): Promise<TransferRiskFlags & { success?: boolean }> => {
      requests.push({ ...approvals });
      if (!approvals.accept_cross_move_risk) return { cross_move_risk: true };
      if (!approvals.accept_directory_move_risk) return { directory_move_risk: true };
      return { success: true };
    };
    const prompts: string[] = [];
    const accepted = await sendAcceptingRisks(send, {
      risks: ['sftp_copy_risk', 'directory_copy_risk', 'cross_move_risk', 'directory_move_risk'],
      confirm: (message) => { prompts.push(message); return true; },
      t,
    });
    assert.equal(accepted.result.success, true);
    assert.equal(prompts.length, 2, 'only the raised risks are asked');
    assert.deepEqual(requests[2], {
      accept_cross_move_risk: true,
      accept_directory_move_risk: true,
    }, 'later retries carry every approval accepted so far');
  }

  // stopWhen hands control back before any question is asked.
  {
    let asked = 0;
    const stopped = await sendAcceptingRisks(async () => ({ pending_conflict_operation: true, saf_publication_risk: true }), {
      risks: ['saf_publication_risk'], confirm: () => { asked++; return true; }, t,
      stopWhen: (result) => Boolean(result.pending_conflict_operation),
    });
    assert.equal(stopped.stopped, true);
    assert.equal(stopped.cancelled, false);
    assert.equal(asked, 0);
  }

  // The risk prompts are catalog keys with one canonical spelling each.
  assert.equal(transferRiskMessage(t, 'directory_copy_risk'),
    'WebDAV directory copies are not snapshots: concurrent changes can affect the copied tree or redirect writes. Interruptions may leave a partial destination. Continue?');
  assert.ok(transferRiskMessage(t, 'saf_publication_risk').includes('overwritten'));
  assert.ok(transferRiskMessage(t, 'best_effort_resume_risk').includes('corrupt'));
});

test('activateTabPane toggles one button and pane pair per tab', () => {
  const makeElement = () => {
    const classes = new Map<string, boolean | undefined>();
    const attrs = new Map<string, string>();
    return {
      classList: { toggle: (name: string, force?: boolean) => classes.set(name, force) },
      setAttribute: (name: string, value: string) => attrs.set(name, value),
      classes,
      attrs,
    };
  };
  const made = new Map<string, ReturnType<typeof makeElement>>();
  const find = (id: string) => {
    if (!made.has(id)) made.set(id, makeElement());
    return made.get(id)!;
  };
  activateTabPane(find, {
    general: ['generalBtn', 'generalPane'],
    network: ['networkBtn', 'networkPane'],
  }, 'network');
  assert.equal(find('networkBtn').classes.get('active'), true);
  assert.equal(find('networkBtn').attrs.get('aria-selected'), 'true');
  assert.equal(find('networkPane').classes.get('active'), true);
  assert.equal(find('generalBtn').classes.get('active'), false);
  assert.equal(find('generalBtn').attrs.get('aria-selected'), 'false');
  assert.equal(find('generalPane').classes.get('active'), false);

  // Missing elements are tolerated; the rest still switch.
  const partial = (id: string) => (id === 'networkBtn' ? null : find(id));
  activateTabPane(partial, {
    general: ['generalBtn', 'generalPane'],
    network: ['networkBtn', 'networkPane'],
  }, 'general');
  assert.equal(find('generalPane').classes.get('active'), true);
  assert.equal(find('networkPane').classes.get('active'), false);
});

test('checkedCheckboxData and setCheckboxesChecked drive list checkboxes', () => {
  const dom = new JSDOM(`<ul><li><input type="checkbox" data-name="one" checked></li>
    <li><input type="checkbox" data-name="two" checked></li>
    <li><input type="checkbox" data-name="three"></li></ul>`);
  const doc = dom.window.document;
  assert.deepEqual(checkedCheckboxData(doc, 'input[type="checkbox"]:checked', 'name'), ['one', 'two']);
  assert.deepEqual(checkedCheckboxData(doc, 'input[type="checkbox"]', 'missing'), ['', '', '']);
  setCheckboxesChecked(doc, 'input[type="checkbox"]', false);
  assert.deepEqual(checkedCheckboxData(doc, 'input[type="checkbox"]:checked', 'name'), []);
  setCheckboxesChecked(doc, 'input[type="checkbox"]', true);
  assert.deepEqual(checkedCheckboxData(doc, 'input[type="checkbox"]:checked', 'name'), ['one', 'two', 'three']);
});

test('decodeBoundedBase64 checks shape, cap and round-trip with per-stage messages', () => {
  const shape = () => new Error('shape failed');
  const content = () => new Error('content failed');

  assert.deepEqual([...decodeBoundedBase64('AQID', 16, { shape, content })], [1, 2, 3]);
  assert.deepEqual([...decodeBoundedBase64('', 16, { shape, content })], []);

  // A non-string or a wrong-length payload never reaches atob.
  assert.throws(() => decodeBoundedBase64(null, 16, { shape, content }), /shape failed/);
  assert.throws(() => decodeBoundedBase64('AQI', 16, { shape, content }), /shape failed/);
  // A string longer than the cap allows is rejected before decoding.
  assert.throws(() => decodeBoundedBase64('AQIDJA==', 3, { shape, content }), /shape failed/);

  // Decoded bytes over the cap and a non-canonical encoding fail the content
  // stage, which defaults to the shape message when no second one is given.
  assert.throws(() => decodeBoundedBase64('AQID', 2, { shape, content }), /content failed/);
  assert.throws(() => decodeBoundedBase64('AB==', 16, { shape, content }), /content failed/);
  assert.throws(() => decodeBoundedBase64('AB==', 16, { shape }), /shape failed/);

  // The RDP chunk decoder refuses an empty payload; the KDrive session allows one.
  assert.throws(() => decodeBoundedBase64('', 16, { shape, content }, false), /content failed/);
});

test('writeClipboardText answers through the injected writer without throwing', async () => {
  const written: string[] = [];
  const writer = {
    writeText: async (text: string) => {
      written.push(text);
    },
  };

  assert.equal(await writeClipboardText(writer, 'hello'), true);
  assert.deepEqual(written, ['hello']);

  assert.equal(await writeClipboardText(null, 'hello'), false);
  assert.equal(await writeClipboardText(undefined, 'hello'), false);
  assert.equal(await writeClipboardText({} as ClipboardWriterLike, 'hello'), false);
  assert.equal(
    await writeClipboardText(
      {
        writeText: async () => {
          throw new Error('denied');
        },
      },
      'hello',
    ),
    false,
  );
});

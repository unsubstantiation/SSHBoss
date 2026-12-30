import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';

import {
  EXTRA_KEYS,
  ForegroundTransferBridge,
  ForegroundTransferController,
  hostCapabilities,
  hostDifferenceReason,
  loadHostCapabilities,
  I18nCatalog,
  LocalRootSwitcher,
  MobileShellController,
  TauriTransport,
  TransportError,
  applyCtrlModifier,
  createTransport,
  applyDropApprovals,
  queueWithOverwriteDecision,
  dropPaths,
  dropRequest,
  droppedLeafName,
  listenNativeFileDrop,
  subscribeNativeFileDrops,
  bindBiometricGateButtons,
  createNativeDropController,
  bindPaneDropEvents,
  bindModalCloseActions,
  bindMenuItemActions,
  bindMenuToggleActions,
  bindPaneSortEvents,
  bindCommanderEnterActions,
  bindRemoteDesktopSelectionInputs,
  bindRemoteDesktopChangeActions,
  bindSiteTunnelCredentialInputs,
  bindInputActionEvents,
  bindChangeActionEvents,
  bindClickActionEvents,
  createCliInputController,
  readBiometricStatus,
  unlockWithBiometrics,
  disableBiometrics,
  enrollBiometrics,
  normalizeDropPayload,
  resolveNativeDropSide,
  openExternalUri,
  requestSafTree,
  shareFiles,
  safLimitationReason,
} from '#core';
import type {
  DropPane, DropPointerPosition, LocalListResult, LocalRootEntry, NativeDropControllerOptions, SafLimitedAction,
  TransportClient,
} from '#core';
import { pageDocument } from './support/page.ts';
import { builtPageHtml } from './support/builtPage.ts';

/** jsdom has no TouchEvent; swipes add the fields the shell reads. */
type TouchLikeEvent = {
  touches?: { clientX: number; clientY: number }[];
  changedTouches?: { clientX: number; clientY: number }[];
} & Event;

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(testsDir, '..', '..');
const hostCapabilityContract = JSON.parse(fs.readFileSync(
  path.join(repoRoot, 'fixtures', 'api', 'host-capabilities-contract.json'), 'utf8',
));
const localFilesContract = JSON.parse(fs.readFileSync(
  path.join(repoRoot, 'fixtures', 'api', 'local-files-contract.json'), 'utf8',
));

function loadUnifiedGuiBundles() {
  const bundles: Record<string, any> = {};
  for (const code of ['de', 'en', 'es', 'fr']) {
    const raw = fs.readFileSync(path.join(repoRoot, 'locales', `${code}.json`), 'utf8');
    bundles[code] = JSON.parse(raw).gui;
  }
  return bundles;
}

test('createTransport builds the native bridge and nothing else', async () => {
  const calls: { cmd: string; args: any }[] = [];
  const tauriClient = createTransport({
    host: {
      __TAURI_INTERNALS__: {
        invoke: async (cmd: string, args: any) => {
          calls.push({ cmd, args });
          return {
            status: 200,
            payload: { connected: false, local_roots: [{ path: 'C:\\', label: 'C:\\', kind: 'drive', read_only: false }] },
          };
        },
      },
    },
  })!;
  assert.equal(tauriClient.mode, 'tauri');
  assert.ok(tauriClient instanceof TauriTransport);

  const status = await tauriClient.get<any>('/api/status');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, 'sshboss_invoke');
  assert.deepEqual(calls[0].args.envelope, {
    method: 'GET',
    path: '/api/status',
    body: {},
  });
  assert.equal(status.local_roots[0].path, 'C:\\');

  // Outside the shell there is no backend to reach, and the page says so
  // rather than pretending a network request could answer.
  assert.equal(createTransport({ host: {} }), null);
});

test('Android outgoing share passes the selected source and preserves native errors', async () => {
  const calls: unknown[] = [];
  const source = { side: 'remote' as const, tab: 7, directory: '/files', names: ['one.txt', 'two.png'] };
  const invoker = { invoke: async (command: string, args?: unknown): Promise<any> => { calls.push({ command, args }); } };
  await shareFiles(source, { invoker });
  assert.deepEqual(calls, [{ command: 'sshboss_share_files', args: source }]);
  await assert.rejects(() => shareFiles(source, { invoker: { invoke: async () => { throw new Error('provider refused'); } } }), /provider refused/);
});

test('native Android commands and desktop drop events stay behind the shared native bridge', async () => {
  const calls: { command: string; args: any }[] = [];
  const callbacks = new Map<number, (event: unknown) => void>();
  const invoker = {
    transformCallback(callback: (event: unknown) => void) {
      const id = callbacks.size + 1;
      callbacks.set(id, callback);
      return id;
    },
    invoke: async (command: string, args?: any): Promise<any> => {
      calls.push({ command, args });
      if (command === 'sshboss_biometric_status') return { available: true, enabled: false };
      if (command === 'sshboss_biometric_unlock') return { success: true };
      if (command === 'plugin:event|listen') return 27;
      return { success: true };
    },
  };
  assert.deepEqual(await readBiometricStatus({ invoker }), { available: true, enabled: false });
  assert.deepEqual(await unlockWithBiometrics({ invoker }), { success: true });
  await disableBiometrics({ invoker });
  await enrollBiometrics('vault-password', { invoker });

  const delivered: unknown[] = [];
  const unlisten = await listenNativeFileDrop(event => delivered.push(event), { invoker });
  const registration = calls.find(call => call.command === 'plugin:event|listen')!;
  assert.equal(registration.args.event, 'native:file-drop');
  assert.equal(registration.args.target.kind, 'Any');
  assert.equal(typeof registration.args.handler, 'number');
  callbacks.get(registration.args.handler)!({ payload: { paths: ['/tmp/drop.txt'] } });
  assert.deepEqual(delivered, [{ payload: { paths: ['/tmp/drop.txt'] } }]);
  unlisten();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(calls.filter(call => call.command === 'plugin:event|unlisten').map(call => call.args), [
    { event: 'native:file-drop', eventId: 27 },
  ]);
  assert.deepEqual(calls.filter(call => call.command.startsWith('sshboss_biometric_')).map(call => call.command), [
    'sshboss_biometric_status',
    'sshboss_biometric_unlock',
    'sshboss_biometric_disable',
    'sshboss_biometric_enroll',
  ]);
  await assert.rejects(() => readBiometricStatus({ invoker: null }), /bridge is not available/);
  const noNativeListener = await listenNativeFileDrop(() => {}, { invoker: null });
  assert.equal(typeof noNativeListener, 'function');
});

test('native drop subscription gates capabilities and owns cleanup safely', async () => {
  const lifecycle = new JSDOM('').window;
  let registrations = 0;
  const unavailable = subscribeNativeFileDrops({ nativeFileDrop: false }, () => {
    assert.fail('an unavailable native drop capability must not deliver events');
  }, {
    lifecycle,
    listen: () => { registrations += 1; return () => {}; },
  });
  unavailable();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(registrations, 0);

  const received: unknown[] = [];
  let deliver!: (event: unknown) => void;
  let unlistened = 0;
  const dispose = subscribeNativeFileDrops({ nativeFileDrop: true }, (payload: any) => {
    received.push(payload);
    if (payload && payload.reject) throw new Error('drop refused');
  }, {
    lifecycle,
    listen: handler => {
      registrations += 1;
      deliver = handler;
      return () => { unlistened += 1; };
    },
  });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(registrations, 1);
  assert.equal(typeof deliver, 'function');

  deliver({ payload: { paths: ['/tmp/one.txt'] } });
  deliver({ paths: ['/tmp/two.txt'] });
  deliver({ payload: { reject: true } });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(received, [
    { paths: ['/tmp/one.txt'] },
    { paths: ['/tmp/two.txt'] },
    { reject: true },
  ]);

  lifecycle.dispatchEvent(new lifecycle.Event('beforeunload'));
  assert.equal(unlistened, 1);
  dispose();
  assert.equal(unlistened, 1, 'cleanup is idempotent after unload');
  deliver({ payload: { paths: ['/tmp/late.txt'] } });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(received.length, 3, 'events after disposal are ignored');
  lifecycle.close();
});

test('native drop registration resolving after disposal is immediately released', async () => {
  let finishRegistration!: (unlisten: () => void) => void;
  let unlistened = 0;
  const dispose = subscribeNativeFileDrops({ nativeFileDrop: true }, () => {}, {
    lifecycle: null,
    listen: () => new Promise(resolve => { finishRegistration = resolve; }),
  });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(typeof finishRegistration, 'function');
  dispose();
  finishRegistration(() => { unlistened += 1; });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(unlistened, 1);
});

test('vault biometric button handlers stay in the typed shared controller', async () => {
  const dom = new JSDOM('<button id="unlock"></button><button id="disable"></button>');
  const doc = pageDocument(dom);
  const calls: string[] = [];
  const callbacks: string[] = [];
  let rejectUnlock = false;
  let rejectDisable = false;
  const invoker = {
    invoke: async (command: string): Promise<any> => {
      calls.push(command);
      if (command === 'sshboss_biometric_unlock' && rejectUnlock) throw new Error('cancelled');
      if (command === 'sshboss_biometric_disable' && rejectDisable) throw new Error('refused');
      return { success: true };
    },
  };
  bindBiometricGateButtons({
    unlock: doc.getElementById<HTMLButtonElement>('unlock'),
    disable: doc.getElementById<HTMLButtonElement>('disable'),
  }, {
    setBusy: busy => callbacks.push(`busy:${busy}`),
    clearError: () => callbacks.push('clear'),
    unlocked: () => callbacks.push('unlocked'),
    unlockFailed: () => callbacks.push('unlock-failed'),
    disabled: () => callbacks.push('disabled'),
    disableFailed: () => callbacks.push('disable-failed'),
  }, { invoker });

  doc.getElementById('unlock').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(callbacks, ['busy:true', 'clear', 'unlocked', 'busy:false']);
  rejectUnlock = true;
  callbacks.length = 0;
  doc.getElementById('unlock').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(callbacks, ['busy:true', 'clear', 'unlock-failed', 'busy:false']);
  rejectDisable = false;
  callbacks.length = 0;
  doc.getElementById('disable').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(callbacks, ['busy:true', 'clear', 'disabled', 'busy:false']);
  rejectDisable = true;
  callbacks.length = 0;
  doc.getElementById('disable').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(callbacks, ['busy:true', 'clear', 'disable-failed', 'busy:false']);
  assert.deepEqual(calls, [
    'sshboss_biometric_unlock',
    'sshboss_biometric_unlock',
    'sshboss_biometric_disable',
    'sshboss_biometric_disable',
  ]);
  dom.window.close();
});

test('vault biometric button rebinding replaces callbacks without duplicate actions', async () => {
  const dom = new JSDOM('<button id="unlock"></button><button id="disable"></button>');
  const doc = pageDocument(dom);
  const buttons = {
    unlock: doc.getElementById<HTMLButtonElement>('unlock'),
    disable: doc.getElementById<HTMLButtonElement>('disable'),
  };
  const obsolete: string[] = [];
  const current: string[] = [];
  const callbacks = (sink: string[]) => ({
    setBusy: (busy: boolean) => sink.push(`busy:${busy}`),
    clearError: () => sink.push('clear'),
    unlocked: () => sink.push('unlocked'),
    unlockFailed: () => sink.push('unlock-failed'),
    disabled: () => sink.push('disabled'),
    disableFailed: () => sink.push('disable-failed'),
  });
  const native = { invoker: { invoke: async (): Promise<any> => ({ success: true }) } };
  bindBiometricGateButtons(buttons, callbacks(obsolete), native);
  bindBiometricGateButtons(buttons, callbacks(current), native);

  buttons.unlock.click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.deepEqual(current, ['busy:true', 'clear', 'unlocked', 'busy:false']);
  assert.deepEqual(obsolete, []);
  dom.window.close();
});

test('TauriTransport retains structured failures for connection and overwrite dialogs', async () => {
  const challenge = { tab: 7, role: 'destination', fingerprint: 'ssh-ed25519 SHA256:test' };
  const client = new TauriTransport({
    invoke: async (_cmd: string, { envelope }: any): Promise<any> => envelope.path === '/api/tabs/open'
      ? { status: 409, payload: { success: false, error: 'Verify host key', challenge } }
      : { status: 409, payload: { success: false, error: 'Already exists', conflicts: ['file.txt'] } },
  });
  await assert.rejects(() => client.post('/api/tabs/open', {}), (error: any) => {
    assert.deepEqual(error.payload.challenge, challenge);
    assert.deepEqual(error.hostKeyChallenge, challenge);
    return true;
  });
  await assert.rejects(() => client.post('/api/transfer/upload', {}), (error: any) => {
    assert.deepEqual(error.payload.conflicts, ['file.txt']);
    return true;
  });
  assert.ok(new TransportError('refused', 403) instanceof Error);
});

test('I18nCatalog consumes unified locales/*.json with CLDR plurals and single-pass safety', () => {
  const catalog = new I18nCatalog(loadUnifiedGuiBundles());
  catalog.setLocale('fr-CA');
  assert.equal(catalog.tn('{count} match', '{count} matches', 0), '0 résultat');

  catalog.setLocale('es-MX');
  assert.equal(catalog.tn('{count} match', '{count} matches', 0), '0 coincidencias');
  assert.equal(
    catalog.t('Line {line}: {snippet}', { line: 4, snippet: '{line} $&' }),
    'Línea 4: {line} $&',
  );

  assert.deepEqual([...catalog.supportedLocales], ['de', 'en', 'es', 'fr']);
  assert.equal(catalog.resolve('it-IT'), null, 'an unshipped locale resolves to null');
  assert.equal(catalog.setLocale('it-IT'), 'en', 'an unshipped locale falls back to English');
  assert.equal(catalog.tn('{count} match', '{count} matches', 1), '1 match');
});

test('LocalRootSwitcher consumes the shared cross-platform local-files response fixture', async () => {
  const dom = new JSDOM('<!doctype html><select id="roots"></select>');
  const doc = pageDocument(dom);
  const selectEl = doc.getElementById<HTMLSelectElement>('roots');
  const calls: string[] = [];
  const navigated: LocalListResult[] = [];
  const localPath = localFilesContract.local_list_response.path;
  const transport = new TauriTransport({
    invoke: async (_cmd: string, { envelope }: any): Promise<any> => {
      calls.push(envelope.path);
      if (envelope.path === '/api/local/roots') {
        return { status: 200, payload: localFilesContract.roots_response };
      }
      if (envelope.path.startsWith('/api/local/list?path=')) {
        return { status: 200, payload: localFilesContract.local_list_response };
      }
      return { status: 404, payload: { error: 'not found' } };
    },
  });
  const switcher = new LocalRootSwitcher({
    transport,
    selectElement: selectEl,
    getTabId: () => 7,
    onNavigate: listing => navigated.push(listing),
  });

  await switcher.refreshRoots(localPath);
  assert.deepEqual(switcher.availableRoots, localFilesContract.roots_response.roots);
  assert.equal(selectEl.value, localPath);
  selectEl.dispatchEvent(new dom.window.Event('change'));
  await new Promise(resolve => setTimeout(resolve, 0));

  assert.deepEqual(navigated, [localFilesContract.local_list_response]);
  assert.deepEqual(calls, [
    '/api/local/roots',
    `/api/local/list?path=${encodeURIComponent(localPath)}&tab=7`,
  ]);
  dom.window.close();
});

test('LocalRootSwitcher translates its own labels through the supplied translator', async () => {
  const dom = new JSDOM('<!doctype html><select id="roots"></select>');
  const doc = pageDocument(dom);
  const selectEl = doc.getElementById<HTMLSelectElement>('roots');
  let roots: LocalRootEntry[] = [];
  const labels: Record<string, string> = {
    'No local roots': 'Sin raíces locales',
    '+ Grant Folder Access…': '+ Conceder acceso a la carpeta…',
    ' · read-only': ' · solo lectura',
  };
  const transport = new TauriTransport({
    invoke: async (_cmd: string, { envelope }: any): Promise<any> => {
      if (envelope.path === '/api/local/roots') return { status: 200, payload: { roots } };
      return { status: 404, payload: { error: 'not found' } };
    },
  });
  const switcher = new LocalRootSwitcher({
    transport,
    selectElement: selectEl,
    onNavigate: () => {},
    translate: message => labels[message] ?? message,
    onRequestAndroidSafTree: async () => null,
  });

  await switcher.refreshRoots('/');
  assert.deepEqual(
    [...selectEl.options].map(option => option.textContent),
    ['Sin raíces locales', '+ Conceder acceso a la carpeta…'],
  );

  roots = [{ path: '/media/usb', label: 'USB', kind: 'drive', read_only: true }];
  await switcher.refreshRoots('/media/usb');
  assert.equal(selectEl.options[0].textContent, 'USB · solo lectura');
  assert.equal(selectEl.options[1].textContent, '+ Conceder acceso a la carpeta…');
  dom.window.close();
});

test('LocalRootSwitcher renders Windows drives and Android SAF folder picker without raw fetch', async () => {
  const dom = new JSDOM('<!doctype html><select id="roots"></select>');
  const doc = pageDocument(dom);
  const selectEl = doc.getElementById<HTMLSelectElement>('roots');

  let roots: LocalRootEntry[] = [
    { path: 'C:\\', label: 'C:\\', kind: 'drive', read_only: false },
    { path: 'D:\\', label: 'D:\\', kind: 'drive', read_only: false },
  ];
  const navigated: LocalListResult[] = [];

  const mockTransport = new TauriTransport({
    invoke: async (_cmd: string, { envelope }: any): Promise<any> => {
      if (envelope.path === '/api/local/roots') {
        return { status: 200, payload: { roots } };
      }
      if (envelope.path.startsWith('/api/local/list?path=')) {
        const decoded = decodeURIComponent(envelope.path.split('=')[1]);
        return {
          status: 200,
          payload: { path: decoded, entries: [{ name: 'Projects', size: 0, is_dir: true }] },
        };
      }
      return { status: 404, payload: { error: 'not found' } };
    },
  });

  const switcher = new LocalRootSwitcher({
    transport: mockTransport,
    selectElement: selectEl,
    onNavigate: (listing) => navigated.push(listing),
    onRequestAndroidSafTree: async () => {
      const safRoot: LocalRootEntry = {
        path: 'content://com.android.externalstorage.documents/tree/primary%3ADownload',
        label: 'Downloads (SAF)',
        kind: 'saf_tree',
        read_only: false,
      };
      roots = [...roots, safRoot];
      return safRoot;
    },
  });

  await switcher.refreshRoots('D:\\work');
  assert.equal(selectEl.hidden, false);
  assert.equal(selectEl.options.length, 3); // C:\, D:\, + Grant Folder Access...
  assert.equal(selectEl.value, 'D:\\');

  // Switch to C:\
  selectEl.value = 'C:\\';
  selectEl.dispatchEvent(new dom.window.Event('change'));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(navigated.length, 1);
  assert.equal(navigated[0].path, 'C:\\');

  // Trigger Android SAF tree grant option
  selectEl.value = '__sshboss_add_saf_tree__';
  selectEl.dispatchEvent(new dom.window.Event('change'));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(navigated.length, 2);
  assert.ok(navigated[1].path.startsWith('content://'));
});

test('LocalRootSwitcher selects the most specific matching root and enforces path boundaries', async () => {
  const dom = new JSDOM('<!doctype html><select id="roots"></select>');
  const doc = pageDocument(dom);
  const selectEl = doc.getElementById<HTMLSelectElement>('roots');
  let roots: LocalRootEntry[] = [
    { path: '/home/alice', label: 'Home (~)', kind: 'posix', read_only: false },
    { path: '/', label: '/', kind: 'posix', read_only: false },
  ];
  const navigated: LocalListResult[] = [];
  const mockTransport = new TauriTransport({
    invoke: async (_cmd: string, { envelope }: any): Promise<any> => {
      if (envelope.path === '/api/local/roots') return { status: 200, payload: { roots } };
      if (envelope.path.startsWith('/api/local/list?path=')) {
        const decoded = decodeURIComponent(envelope.path.split('=')[1]);
        return { status: 200, payload: { path: decoded, entries: [] } };
      }
      return { status: 404, payload: { error: 'not found' } };
    },
  });
  const switcher = new LocalRootSwitcher({
    transport: mockTransport,
    selectElement: selectEl,
    onNavigate: (listing) => navigated.push(listing),
  });

  // Under `/home/alice/projects`, `Home (~)` must stay selected instead of `/` overriding it.
  await switcher.refreshRoots('/home/alice/projects');
  assert.equal(selectEl.value, '/home/alice');

  // Switching from `Home (~)` to `/` fires `change` and navigates to `/`.
  selectEl.value = '/';
  selectEl.dispatchEvent(new dom.window.Event('change'));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(navigated.length, 1);
  assert.equal(navigated[0].path, '/');

  // Segment boundary: `/home/al` must NOT match `/home/alice`.
  roots = [
    { path: '/home/al', label: 'Other', kind: 'posix', read_only: false },
    { path: '/', label: '/', kind: 'posix', read_only: false },
  ];
  await switcher.refreshRoots('/home/alice');
  assert.equal(selectEl.value, '/');

  // Windows `Home` vs `C:\`: `Home` wins for `C:\Users\Alice\Documents`.
  roots = [
    { path: 'C:\\Users\\Alice', label: 'Home', kind: 'drive', read_only: false },
    { path: 'C:\\', label: 'C:\\', kind: 'drive', read_only: false },
  ];
  await switcher.refreshRoots('C:\\Users\\Alice\\Documents');
  assert.equal(selectEl.value, 'C:\\Users\\Alice');
});

test('MobileShellController handles touch pane switching and terminal extra-key sequences', () => {
  const dom = new JSDOM('<!doctype html><div id="app"></div>');
  const doc = pageDocument(dom);
  const root = doc.getElementById('app');
  const emitted: string[] = [];

  const mobile = new MobileShellController({
    rootElement: root,
    onTerminalInput: (seq) => emitted.push(seq),
  });

  assert.equal(EXTRA_KEYS.length, 12);
  assert.equal(mobile.pane, 'local');
  mobile.setActivePane('terminal');
  assert.equal(root.dataset.mobilePane, 'terminal');

  mobile.pressExtraKey('esc');
  mobile.pressExtraKey('up');
  assert.deepEqual(emitted, ['\x1b', '\x1b[A']);

  // Sticky Ctrl latch + 'c' => SIGINT (\x03) and auto-unlatches
  assert.equal(mobile.pressExtraKey('ctrl'), null);
  assert.equal(mobile.isCtrlLatched, true);
  assert.equal(mobile.transformTextInput('c'), '\x03');
  assert.equal(mobile.isCtrlLatched, false);
  assert.equal(applyCtrlModifier('d'), '\x04');
});

test('the extra-key arrows follow application-cursor mode', () => {
  // `vi`, `less` and every other full-screen program switch the arrows to the
  // ESC O A form. A row that always sent ESC [ A moved the cursor nowhere in
  // them, which on a phone is the only way to move it.
  const dom = new JSDOM('<!doctype html><div id="app"></div>');
  const doc = pageDocument(dom);
  const root = doc.getElementById('app');
  const emitted: string[] = [];
  const mobile = new MobileShellController({
    rootElement: root,
    onTerminalInput: (seq) => emitted.push(seq),
  });

  mobile.pressExtraKey('up');
  assert.deepEqual(emitted, ['\x1b[A'], 'normal mode uses the cursor-key form');

  mobile.setApplicationCursor(true);
  emitted.length = 0;
  mobile.pressExtraKey('up');
  mobile.pressExtraKey('left');
  assert.deepEqual(emitted, ['\x1bOA', '\x1bOD'], 'application mode uses the SS3 form');

  mobile.setApplicationCursor(false);
  emitted.length = 0;
  mobile.pressExtraKey('down');
  assert.deepEqual(emitted, ['\x1b[B'], 'leaving the program restores normal mode');
});

test('Built ui/dist/index.html mounts the local root switcher in the native app', async () => {
  const distHtml = builtPageHtml(path.join(repoRoot, 'ui', 'dist'));
  const requested: string[] = [];

  const dom = new JSDOM(distHtml, {
    url: 'http://ipc.localhost/',
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    beforeParse(window) {
      // The page has one backend: the native bridge. A network request would
      // mean a browser host came back.
      window.fetch = async () => {
        throw new Error('fetch() must never be called: the page has no HTTP host');
      };
      window.__TAURI_INTERNALS__ = {
        invoke: async (_cmd: string, args: any) => {
          const target = args.envelope.path;
          requested.push(target);
          let payload: object = { success: true };
          if (target === '/api/host/capabilities') {
            payload = hostCapabilityContract.profiles.linux;
          } else if (target.includes('/api/vault/status')) {
            payload = { success: true, vault: 'unlocked' };
          } else if (target.includes('/api/status')) {
            payload = { connected: false, active_tab: null, tabs: [], local_dir: '/home/alice' };
          } else if (target.includes('/api/local/roots')) {
            payload = {
              success: true,
              roots: [
                { path: '/', label: '/', kind: 'posix', read_only: false },
                { path: '/home/alice', label: 'Home', kind: 'posix', read_only: false },
              ],
            };
          } else if (target.includes('/api/local/list')) {
            payload = { success: true, path: '/home/alice', entries: [] };
          }
          return { status: 200, payload };
        },
      };
    },
  });
  const doc = pageDocument(dom);

  await new Promise((resolve) => setTimeout(resolve, 400));
  const select = doc.getElementById('localRootSelect');
  assert.ok(select, 'the local pane header owns the root selector');
  assert.ok(requested.some((url) => url.includes('/api/local/roots')));
  assert.deepEqual(
    [...select.options].map((option) => option.textContent),
    ['/', 'Home'],
  );
  // More than one root means the control is visible; one root hides it again.
  assert.equal(select.hidden, false);
  dom.window.close();
});

test('host capabilities are parsed from the Rust-owned contract, never inferred from a WebView user agent', () => {
  const fixture = hostCapabilityContract;
  const linux = hostCapabilities(fixture.profiles.linux);
  const windows = hostCapabilities(fixture.profiles.windows);
  const android = hostCapabilities(fixture.profiles.android);

  // The shared service/frontend contract is identical across Linux, Windows,
  // and Android. Native integrations are separate and come from the host DTO.
  for (const caps of [linux, windows, android]) {
    assert.equal(caps.transport, 'tauri');
    assert.equal(caps.nativeIpc, true);
    assert.equal(caps.localRoots, true);
    assert.equal(caps.fileDrop, true);
    assert.equal(caps.terminal, true);
  }

  assert.equal(linux.desktopLaunchers, true);
  assert.equal(windows.desktopLaunchers, true);
  assert.equal(android.desktopLaunchers, true);
  assert.equal(linux.nativeFileDrop, true);
  assert.equal(windows.nativeFileDrop, true);
  assert.equal(android.nativeFileDrop, false);
  for (const bridge of ['safTrees', 'shareIntents', 'foregroundTransfers', 'biometrics'] as const) {
    assert.equal(android[bridge], true, `${bridge} is registered by the Android host`);
  }
  assert.equal(android.backgroundTransfers, true);

  // Every supported host registers a biometric bridge: Android Keystore,
  // Windows Hello, or fprintd. Whether a biometric is enrolled is the
  // runtime status, not this capability.
  assert.equal(linux.biometrics, true, 'biometrics is registered by the Linux host');
  assert.equal(windows.biometrics, true, 'biometrics is registered by the Windows host');

  const missingAndroidBridge = hostCapabilities({
    ...fixture.profiles.android,
    safTrees: false,
    shareIntents: false,
    foregroundTransfers: false,
    backgroundTransfers: false,
    biometrics: false,
  });
  assert.match(hostDifferenceReason('safTrees', missingAndroidBridge) ?? '', /not available/);
  assert.match(hostDifferenceReason('shareIntents', missingAndroidBridge) ?? '', /not integrated/);
  assert.match(hostDifferenceReason('biometrics', missingAndroidBridge) ?? '', /vault password/);
  assert.match(hostDifferenceReason('foregroundTransfers', missingAndroidBridge) ?? '', /not available/);

  assert.equal(linux.sshAgent, true);
  assert.equal(windows.sshAgent, true);
  assert.equal(android.sshAgent, false);
  assert.equal(hostDifferenceReason('sshAgent', linux), null);
  assert.match(hostDifferenceReason('sshAgent', android) ?? '', /private key file/);

  assert.equal(linux.nx3, true, 'nxproxy sessions are wired on linux');
  assert.equal(windows.nx3, true, 'nxproxy sessions are wired on windows');
  assert.equal(android.nx3, false, 'nxproxy sessions stay unwired on android');
  assert.equal(hostDifferenceReason('nx3', linux), null);
  assert.match(hostDifferenceReason('nx3', android) ?? '', /nxproxy/);
  assert.equal(linux.nxViewer, true, 'NX browser viewer tools are wired on linux');
  assert.equal(windows.nxViewer, false, 'NX browser viewer stays off windows');
  assert.equal(android.nxViewer, false, 'NX browser viewer stays off android');
  assert.equal(hostDifferenceReason('nxViewer', linux), null);
  assert.match(hostDifferenceReason('nxViewer', android) ?? '', /Xvfb/);
  assert.equal(hostDifferenceReason('desktopLaunchers', android), null);
  assert.equal(hostDifferenceReason('terminal', android), null);

  // A complete response is required. Unknown, missing or malformed data fails
  // closed, and neither Linux nor Android user-agent text changes that answer.
  const unavailable = hostCapabilities(null);
  assert.equal(unavailable.platform, 'unknown');
  assert.equal(unavailable.nativeIpc, false);
  assert.equal(unavailable.safTrees, false);
  assert.equal(hostCapabilities({ ...fixture.profiles.linux, platform: 'macos' }).platform, 'unknown');
  const fakeAndroid = { navigator: { userAgent: 'Mozilla/5.0 (Linux; Android 14)' } };
  assert.equal(hostCapabilities(fakeAndroid).platform, 'unknown');
  assert.equal(hostCapabilities(fakeAndroid).safTrees, false);
  const unsupportedProfile = hostCapabilities({ ...fixture.profiles.linux, platform: 'unknown' });
  assert.equal(unsupportedProfile.nativeIpc, false);
  assert.equal(unsupportedProfile.terminal, false);
  assert.equal(unsupportedProfile.desktopLaunchers, false);
});

test('host capability loading uses the shared API boundary and fails closed on errors', async () => {
  const requests: string[] = [];
  const loaded = await loadHostCapabilities(async path => {
    requests.push(path);
    return hostCapabilityContract.profiles.android;
  });
  assert.deepEqual(requests, ['/api/host/capabilities']);
  assert.equal(loaded.platform, 'android');
  assert.equal(loaded.biometrics, true);

  const unavailable = await loadHostCapabilities(async () => {
    throw new Error('native IPC unavailable');
  });
  assert.equal(unavailable.platform, 'unknown');
  assert.equal(unavailable.nativeIpc, false);
  assert.equal(unavailable.biometrics, false);

  const malformed = await loadHostCapabilities(async () => ({ platform: 'android', safTrees: true }));
  assert.equal(malformed.platform, 'unknown');
  assert.equal(malformed.safTrees, false);
});

test('Android external URI dispatch opens web links and rejects viewer and unsafe URIs', async () => {
  const calls: { command: string; payload: any }[] = [];
  const invoker = {
    invoke: async (command: string, payload?: any): Promise<any> => {
      calls.push({ command, payload });
      return { opened: true };
    },
  };
  const uriFixture = JSON.parse(fs.readFileSync(
    path.join(repoRoot, 'fixtures', 'external-uris.json'),
    'utf8',
  ));
  for (const uri of uriFixture.allowed) {
    assert.equal(await openExternalUri(uri, { invoker }), true, uri);
  }
  assert.deepEqual(calls.map((call) => call.command),
    Array(uriFixture.allowed.length).fill('sshboss_open_external_uri'));
  assert.deepEqual(calls.map((call) => call.payload.uri), uriFixture.allowed);

  const dispatched = calls.length;
  for (const uri of uriFixture.refused) {
    assert.equal(await openExternalUri(uri, { invoker }), false, uri);
  }
  // Refused URIs never reach the native bridge.
  assert.equal(calls.length, dispatched);
  assert.equal(await openExternalUri('https://example.com/', { invoker: null }), false);
  assert.equal(calls.length, dispatched);
});

test('the SAF picker degrades to null where no shell can open one', async () => {
  // No `__TAURI_INTERNALS__`: the bundle must not throw or claim a folder.
  assert.equal(await requestSafTree({ invoker: null }), null);

  const invoked: string[] = [];
  const granted = await requestSafTree({
    registerTree: async (uri) => {
      invoked.push(uri);
      return { path: uri, label: 'Granted', kind: 'saf_tree', read_only: false };
    },
    invoker: {
      invoke: async (cmd): Promise<any> => {
        assert.equal(cmd, 'sshboss_pick_saf_tree');
        return { uri: 'content://com.android.externalstorage.documents/tree/primary%3ADownload' };
      },
    },
  });
  assert.equal(granted?.kind, 'saf_tree');
  assert.deepEqual(invoked, ['content://com.android.externalstorage.documents/tree/primary%3ADownload']);

  // A cancelled picker is not an error and not a root.
  assert.equal(
    await requestSafTree({ invoker: { invoke: async (): Promise<any> => ({ cancelled: true }) } }),
    null,
  );
});

test('the foreground bridge drops duplicate percentages and stops cleanly', async () => {
  const calls: [cmd: string, args: unknown][] = [];
  const bridge = new ForegroundTransferBridge({
    invoke: async (cmd, args): Promise<any> => {
      calls.push([cmd, args]);
      return {};
    },
  });
  assert.equal(bridge.available, true);
  assert.equal(await bridge.start('Uploading 3 files', 3), true);
  assert.equal(await bridge.update(1, 10), true);
  assert.equal(await bridge.update(1, 10), true); // same percent: no invoke
  assert.equal(await bridge.update(5, 10), true);
  assert.equal(await bridge.stop(), true);
  assert.deepEqual(
    calls.map(([cmd]) => cmd),
    ['sshboss_foreground_start', 'sshboss_foreground_update', 'sshboss_foreground_update', 'sshboss_foreground_stop'],
  );
  assert.deepEqual(calls[0][1], { title: 'Uploading 3 files', ongoing: 3 });
  assert.equal(bridge.isRunning, false);

  // Default ongoing count is coerced to a valid integer for Tauri command deserialization.
  assert.equal(await bridge.start('Remote desktop'), true);
  assert.deepEqual(calls.at(-1), ['sshboss_foreground_start', { title: 'Remote desktop', ongoing: 1 }]);
  assert.equal(await bridge.stop(), true);

  // Without a shell the bridge is inert rather than throwing at every call.
  const absent = new ForegroundTransferBridge(null);
  assert.equal(absent.available, false);
  assert.equal(await absent.start('x', 1), false);
  assert.equal(await absent.update(1, 2), false);
  assert.equal(await absent.stop(), false);
});

test('foreground transfer controller prioritizes queue work, terminal sessions and tunnel keepalives', () => {
  const calls: unknown[][] = [];
  let running = false;
  const bridge = {
    available: true,
    get isRunning() { return running; },
    async start(title: string, ongoing?: number) {
      calls.push(['start', title, ongoing]);
      running = true;
      return true;
    },
    async update(done: number, total: number) {
      calls.push(['update', done, total]);
      return true;
    },
    async stop() {
      calls.push(['stop']);
      running = false;
      return true;
    },
  };
  const controller = new ForegroundTransferController({
    getBridge: () => bridge,
    transferTitle: count => `Transfer Queue (${count})`,
    terminalTitle: kind => kind === 'mosh' ? 'Mosh Terminal' : 'Terminal',
  });

  controller.sync([
    { status: 'Queued', bytes_done: 0, bytes_total: 0 },
    { status: 'Running', bytes_done: 256, bytes_total: 1024 },
  ], 'mosh');
  controller.sync([{ status: 'Running', bytes_done: 512, bytes_total: 1024 }]);
  controller.sync([], 'mosh');
  controller.sync([], 'mosh');
  controller.sync([]);

  assert.deepEqual(calls, [
    ['start', 'Transfer Queue (2)', 2],
    ['update', 256, 1024],
    ['update', 512, 1024],
    ['start', 'Mosh Terminal', 1],
    ['stop'],
  ]);
});

test('foreground transfer controller stays inert without the registered capability bridge', () => {
  const controller = new ForegroundTransferController({
    getBridge: () => null,
    transferTitle: count => `Transfer Queue (${count})`,
    terminalTitle: kind => kind === 'mosh' ? 'Mosh Terminal' : 'Terminal',
  });
  assert.doesNotThrow(() => controller.sync([{ status: 'Running', bytes_done: 1, bytes_total: 2 }], 'terminal'));
});

test('shared pane event binding wires drag, drop and context menus and cleans up', () => {
  const dom = new JSDOM(`
    <div class="pane" data-shell-pane="local"><div class="file-table-container"></div></div>
    <div class="pane" data-shell-pane="remote"><div class="file-table-container"></div></div>
  `);
  const doc = pageDocument(dom);
  const calls: string[][] = [];
  const handlers = {
    dragOver: (side: DropPane, event: Event) => calls.push(['dragover', side, event.type]),
    dragLeave: (side: DropPane, event: Event) => calls.push(['dragleave', side, event.type]),
    drop: (side: DropPane, event: Event) => { calls.push(['drop', side, event.type]); },
    contextMenu: (side: DropPane, event: Event) => calls.push(['contextmenu', side, event.type]),
  };
  const unbind = bindPaneDropEvents(doc, handlers);
  const local = doc.querySelector('[data-shell-pane="local"]');
  const remote = doc.querySelector('[data-shell-pane="remote"]');
  const fileContainer = remote.querySelector('.file-table-container');
  for (const type of ['dragover', 'dragleave', 'drop']) {
    local.dispatchEvent(new dom.window.Event(type, {bubbles: true}));
  }
  fileContainer.dispatchEvent(new dom.window.MouseEvent('contextmenu', {bubbles: true}));
  assert.deepEqual(calls, [
    ['dragover', 'local', 'dragover'],
    ['dragleave', 'local', 'dragleave'],
    ['drop', 'local', 'drop'],
    ['contextmenu', 'remote', 'contextmenu'],
  ]);
  unbind();
  unbind();
  remote.dispatchEvent(new dom.window.Event('drop', {bubbles: true}));
  fileContainer.dispatchEvent(new dom.window.MouseEvent('contextmenu', {bubbles: true}));
  assert.equal(calls.length, 4, 'cleanup is idempotent and removes every listener');
  dom.window.close();
});

test('modal close actions are delegated, work for later nodes and detach safely', () => {
  const dom = new JSDOM('<!doctype html><main id="app"><button data-close-modal="help"><span>Close</span></button></main>');
  const doc = pageDocument(dom);
  const calls: string[] = [];
  const unbind = bindModalCloseActions(doc, id => calls.push(id));
  doc.querySelector('span').click();
  const dynamic = doc.createElement('button');
  dynamic.dataset.closeModal = 'preferences';
  doc.querySelector('main').append(dynamic);
  dynamic.click();
  assert.deepEqual(calls, ['help', 'preferences']);
  unbind();
  unbind();
  dynamic.click();
  assert.deepEqual(calls, ['help', 'preferences'], 'cleanup is idempotent');
  dom.window.close();
});

test('menu item actions delegate typed callbacks for nested and dynamic controls', () => {
  const dom = new JSDOM('<!doctype html><main><button data-menu-action="open-site"><span>Open site</span></button><button data-menu-action="unknown"></button></main>');
  const doc = pageDocument(dom);
  const calls: unknown[][] = [];
  const unbind = bindMenuItemActions(doc, {
    'open-site': (trigger, event) => calls.push([trigger.dataset.menuAction, trigger.tagName, event.type]),
  });
  doc.querySelector('span').click();
  doc.querySelector('[data-menu-action="unknown"]').click();
  const dynamic = doc.createElement('button');
  dynamic.dataset.menuAction = 'open-site';
  doc.querySelector('main').append(dynamic);
  dynamic.click();
  assert.deepEqual(calls, [
    ['open-site', 'BUTTON', 'click'],
    ['open-site', 'BUTTON', 'click'],
  ]);
  unbind();
  unbind();
  dynamic.click();
  assert.equal(calls.length, 2, 'cleanup is idempotent');
  dom.window.close();
});

test('menu toggle actions preserve their target and detach safely', () => {
  const dom = new JSDOM('<!doctype html><main><button data-toggle-menu="filesMenu"><span>Files</span></button></main>');
  const doc = pageDocument(dom);
  const calls: unknown[][] = [];
  const unbind = bindMenuToggleActions(doc, (id, trigger) => calls.push([id, trigger]));
  doc.querySelector('span').click();
  const trigger = doc.querySelector('button');
  assert.deepEqual(calls, [['filesMenu', trigger]]);
  unbind();
  trigger.click();
  assert.equal(calls.length, 1);
  dom.window.close();
});

test('pane sort headers delegate click, Enter and Space actions with idempotent cleanup', () => {
  const dom = new JSDOM('<!doctype html><main><table><thead><tr><th data-sort-side="local" data-sort-col="size" tabindex="0"><span>Size</span></th></tr></thead></table></main>');
  const doc = pageDocument(dom);
  const calls: string[][] = [];
  const unbind = bindPaneSortEvents(doc, (side, column) => calls.push([side, column]));
  const header = doc.querySelector('th');
  doc.querySelector('span').click();
  const enter = new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
  header.dispatchEvent(enter);
  const space = new dom.window.KeyboardEvent('keydown', {key: ' ', bubbles: true, cancelable: true});
  header.dispatchEvent(space);

  const dynamic = doc.createElement('th');
  dynamic.dataset.sortSide = 'remote';
  dynamic.dataset.sortCol = 'mtime';
  doc.querySelector('tr').append(dynamic);
  dynamic.click();
  const unsupportedKey = new dom.window.KeyboardEvent('keydown', {key: 'Tab', bubbles: true, cancelable: true});
  dynamic.dispatchEvent(unsupportedKey);
  const invalidSide = doc.createElement('th');
  invalidSide.dataset.sortSide = 'other';
  invalidSide.dataset.sortCol = 'name';
  doc.querySelector('tr').append(invalidSide);
  invalidSide.click();

  assert.equal(enter.defaultPrevented, true);
  assert.equal(space.defaultPrevented, true);
  assert.equal(unsupportedKey.defaultPrevented, false);
  assert.deepEqual(calls, [
    ['local', 'size'],
    ['local', 'size'],
    ['local', 'size'],
    ['remote', 'mtime'],
  ]);
  unbind();
  unbind();
  dynamic.click();
  assert.equal(calls.length, 4, 'cleanup is idempotent and detaches both event types');
  dom.window.close();
});

test('Commander Enter actions route path and quick-connect keys with the original defaults', () => {
  const dom = new JSDOM('<!doctype html><main><input data-enter-action="local-path"><input data-enter-action="remote-path"><div data-enter-action="quick-connect"><button><span>Connect</span></button></div></main>');
  const doc = pageDocument(dom);
  const calls: string[] = [];
  const unbind = bindCommanderEnterActions(doc, {
    localPath: () => calls.push('local'),
    remotePath: () => calls.push('remote'),
    quickConnect: () => calls.push('quick'),
  });
  const [local, remote] = doc.querySelectorAll('input');
  const localEnter = new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
  local.dispatchEvent(localEnter);
  const remoteEnter = new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
  remote.dispatchEvent(remoteEnter);
  const quickEnter = new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
  doc.querySelector('span').dispatchEvent(quickEnter);
  const otherKey = new dom.window.KeyboardEvent('keydown', {key: ' ', bubbles: true, cancelable: true});
  local.dispatchEvent(otherKey);

  assert.deepEqual(calls, ['local', 'remote', 'quick']);
  assert.equal(localEnter.defaultPrevented, false, 'path Enter keeps its original default behavior');
  assert.equal(remoteEnter.defaultPrevented, false, 'remote path Enter keeps its original default behavior');
  assert.equal(quickEnter.defaultPrevented, true, 'quick-connect Enter suppresses its default action');
  assert.equal(otherKey.defaultPrevented, false);

  const dynamic = doc.createElement('input');
  dynamic.dataset.enterAction = 'local-path';
  doc.querySelector('main').append(dynamic);
  dynamic.dispatchEvent(new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
  assert.deepEqual(calls, ['local', 'remote', 'quick', 'local']);
  unbind();
  unbind();
  dynamic.dispatchEvent(new dom.window.KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
  assert.deepEqual(calls, ['local', 'remote', 'quick', 'local'], 'cleanup is idempotent');
  dom.window.close();
});

test('CLI input controller handles submission, history, completion, and disposal', () => {
  const dom = new JSDOM('<!doctype html><input id="cliInput"><div id="cliOutput"></div>');
  const doc = pageDocument(dom);
  const input = doc.getElementById<HTMLInputElement>('cliInput');
  const output = doc.getElementById('cliOutput');
  let executions = 0;
  const controller = createCliInputController({
    input,
    output,
    execute: () => { executions += 1; },
    maxHistory: 2,
  });
  const press = (key: string) => {
    const event = new dom.window.KeyboardEvent('keydown', {key, bubbles: true, cancelable: true});
    input.dispatchEvent(event);
    return event;
  };

  const enter = press('Enter');
  assert.equal(enter.defaultPrevented, true);
  assert.equal(executions, 1);
  controller.recordCommand('pwd');
  controller.recordCommand('stat');
  input.value = 'draft';
  assert.equal(press('ArrowUp').defaultPrevented, true);
  assert.equal(input.value, 'stat');
  press('ArrowUp');
  assert.equal(input.value, 'pwd');
  press('ArrowDown');
  assert.equal(input.value, 'stat');
  press('ArrowDown');
  assert.equal(input.value, 'draft', 'history navigation restores the current draft');

  input.value = 'syn';
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(input.value, 'synchronize ');
  input.value = 'p';
  press('Tab');
  assert.equal(input.value, 'p');
  assert.match(output.textContent, /presets  property  put  pwd/);
  input.value = 'pwd ';
  const argumentTab = press('Tab');
  assert.equal(argumentTab.defaultPrevented, false, 'Tab remains available after a command argument begins');
  assert.equal(input.value, 'pwd ');

  controller.recordCommand('one');
  controller.recordCommand('two');
  controller.recordCommand('three');
  input.value = 'scratch';
  press('ArrowUp');
  assert.equal(input.value, 'three');
  press('ArrowUp');
  assert.equal(input.value, 'two', 'history is capped at the configured length');

  controller.dispose();
  controller.dispose();
  const afterDispose = press('Enter');
  assert.equal(afterDispose.defaultPrevented, false);
  assert.equal(executions, 1, 'disposed listeners no longer submit commands');
  dom.window.close();
});

test('Remote Desktop host and port input events are bound through a typed listener', () => {
  const dom = new JSDOM(`<!doctype html>
    <input id="remoteDesktopHost" data-remote-desktop-selection-input />
    <input id="remoteDesktopPort" data-remote-desktop-selection-input />
    <input id="unrelatedInput" />
  `);
  const doc = pageDocument(dom);
  let changes = 0;
  const unbind = bindRemoteDesktopSelectionInputs(doc, () => { changes++; });
  const dispatchInput = (id: string) => {
    doc.getElementById(id).dispatchEvent(new dom.window.Event('input', {bubbles: true}));
  };

  dispatchInput('remoteDesktopHost');
  dispatchInput('remoteDesktopPort');
  dispatchInput('unrelatedInput');
  assert.equal(changes, 2, 'only host and port input events update the selection');

  unbind();
  unbind();
  dispatchInput('remoteDesktopHost');
  dispatchInput('remoteDesktopPort');
  assert.equal(changes, 2, 'disposing the listener is idempotent');
  dom.window.close();
});

test('Remote Desktop select and checkbox changes dispatch typed actions and clean up', () => {
  const dom = new JSDOM(`<!doctype html>
    <select id="remoteDesktopTab" data-remote-desktop-change="selection"><option value="1">One</option></select>
    <select id="remoteDesktopKind" data-remote-desktop-change="kind"><option value="rdp">RDP</option></select>
    <input id="remoteDesktopXfce" type="checkbox" data-remote-desktop-change="xfce" />
    <select id="remoteDesktopBackend" data-remote-desktop-change="backend"></select>
    <select id="unknownAction" data-remote-desktop-change="unknown"></select>
    <select id="unrelatedSelect"></select>
  `);
  const doc = pageDocument(dom);
  const calls: string[] = [];
  const unbind = bindRemoteDesktopChangeActions(doc, {
    selection: () => calls.push('selection'),
    kind: () => calls.push('kind'),
    backend: () => calls.push('backend'),
    xfce: () => calls.push('xfce'),
  });
  const dispatchChange = (id: string) => {
    doc.getElementById(id).dispatchEvent(new dom.window.Event('change', {bubbles: true}));
  };

  dispatchChange('remoteDesktopTab');
  dispatchChange('remoteDesktopKind');
  dispatchChange('remoteDesktopBackend');
  dispatchChange('remoteDesktopXfce');
  dispatchChange('unknownAction');
  dispatchChange('unrelatedSelect');
  assert.deepEqual(calls, ['selection', 'kind', 'backend', 'xfce']);

  unbind();
  unbind();
  dispatchChange('remoteDesktopTab');
  assert.equal(calls.length, 4, 'disposed handlers do not receive further changes');
  dom.window.close();
});

test('Site Manager tunnel credential inputs use a typed listener with idempotent cleanup', () => {
  const dom = new JSDOM(`<!doctype html>
    <input id="siteTunnelPass" data-site-tunnel-credential />
    <input id="siteTunnelPassphrase" data-site-tunnel-credential />
    <input id="unrelatedInput" />
  `);
  const doc = pageDocument(dom);
  let changes = 0;
  const unbind = bindSiteTunnelCredentialInputs(doc, () => { changes++; });
  const dispatchInput = (id: string) => {
    doc.getElementById(id).dispatchEvent(new dom.window.Event('input', {bubbles: true}));
  };

  dispatchInput('siteTunnelPass');
  dispatchInput('siteTunnelPassphrase');
  dispatchInput('unrelatedInput');
  assert.equal(changes, 2, 'only tunnel password and passphrase inputs clear the tunnel error');

  unbind();
  unbind();
  dispatchInput('siteTunnelPass');
  dispatchInput('siteTunnelPassphrase');
  assert.equal(changes, 2, 'disposal detaches the delegated listener once');
  dom.window.close();
});

test('shared typed input actions route matching inputs and detach idempotently', () => {
  const dom = new JSDOM(`<!doctype html>
    <input id="localFilter" data-input-action="filter-local-pane" value="*.rs" />
    <textarea id="scriptEditor" data-input-action="save-script">echo ready</textarea>
    <input id="unknownAction" data-input-action="not-registered" />
    <input id="unrelatedInput" />
  `);
  const doc = pageDocument(dom);
  const calls: string[][] = [];
  const unbind = bindInputActionEvents(doc, {
    'filter-local-pane': input => calls.push(['filter-local-pane', input.value]),
    'save-script': input => calls.push(['save-script', input.value]),
  });
  const dispatchInput = (id: string) => {
    doc.getElementById(id).dispatchEvent(new dom.window.Event('input', {bubbles: true}));
  };

  dispatchInput('localFilter');
  dispatchInput('scriptEditor');
  dispatchInput('unknownAction');
  dispatchInput('unrelatedInput');
  assert.deepEqual(calls, [['filter-local-pane', '*.rs'], ['save-script', 'echo ready']]);

  unbind();
  unbind();
  dispatchInput('localFilter');
  assert.equal(calls.length, 2, 'disposed input actions are not called again');
  dom.window.close();
});

test('shared typed change actions route form and file-input events and detach idempotently', () => {
  const dom = new JSDOM(`<!doctype html>
    <select id="siteProtocol" data-change-action="site-protocol"><option value="sftp">SFTP</option></select>
    <input id="siteKeyFileInput" type="file" data-change-action="site-key-file" />
    <input id="syncMirror" type="checkbox" data-change-action="sync-mirror" />
    <select id="unknownAction" data-change-action="not-registered"></select>
    <select id="unrelatedSelect"></select>
  `);
  const doc = pageDocument(dom);
  const calls: string[][] = [];
  const unbind = bindChangeActionEvents(doc, {
    'site-protocol': target => calls.push(['site-protocol', target.id]),
    'site-key-file': (target, event) => calls.push(['site-key-file', target.id, (event.target as HTMLElement).id]),
    'sync-mirror': target => calls.push(['sync-mirror', target.id]),
  });
  const dispatchChange = (id: string) => {
    doc.getElementById(id).dispatchEvent(new dom.window.Event('change', {bubbles: true}));
  };

  dispatchChange('siteProtocol');
  dispatchChange('siteKeyFileInput');
  dispatchChange('syncMirror');
  dispatchChange('unknownAction');
  dispatchChange('unrelatedSelect');
  assert.deepEqual(calls, [
    ['site-protocol', 'siteProtocol'],
    ['site-key-file', 'siteKeyFileInput', 'siteKeyFileInput'],
    ['sync-mirror', 'syncMirror'],
  ]);

  unbind();
  unbind();
  dispatchChange('siteProtocol');
  assert.equal(calls.length, 3, 'disposed handlers do not receive later changes');
  dom.window.close();
});

test('shared typed click actions route nested and dynamic controls in bubble order', () => {
  const dom = new JSDOM('<!doctype html><main><div data-click-action="focus-pane"><button data-click-action="copy"><span>Copy</span></button></div></main>');
  const doc = pageDocument(dom);
  const calls: string[][] = [];
  const unbind = bindClickActionEvents(doc, {
    'focus-pane': target => calls.push(['focus', target.tagName]),
    copy: (target, event) => {
      calls.push(['copy', target.tagName, event.type]);
      return false;
    },
  });
  const nestedButton = doc.querySelector('button');
  nestedButton.addEventListener('click', () => nestedButton.remove());
  doc.querySelector('span').click();
  assert.deepEqual(calls, [
    ['copy', 'BUTTON', 'click'],
    ['focus', 'DIV'],
  ]);
  const dynamic = doc.createElement('button');
  dynamic.dataset.clickAction = 'copy';
  doc.querySelector('main').append(dynamic);
  const dynamicClick = new dom.window.MouseEvent('click', {bubbles: true, cancelable: true});
  dynamic.dispatchEvent(dynamicClick);
  assert.equal(dynamicClick.defaultPrevented, true, 'a false action result cancels the native default');
  assert.equal(calls.length, 3, 'new delegated controls are handled');
  unbind();
  unbind();
  dynamic.click();
  assert.equal(calls.length, 3, 'cleanup is idempotent');
  dom.window.close();
});

test('the shared page has no static inline event attributes and registers every delegated action', () => {
  const html = fs.readFileSync(path.join(repoRoot, 'ui', 'web', 'index.html'), 'utf8');
  const appTs = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'app.ts'), 'utf8');
  const doc = new JSDOM(html).window.document;
  const inlineHandlers = [...doc.querySelectorAll('*')]
    .flatMap(element => element.getAttributeNames().filter(name => /^on[a-z]+$/i.test(name)));
  assert.equal(inlineHandlers.length, 0,
    `static inline event-handler attributes remain: ${inlineHandlers.join(', ')}`);
  assert.doesNotMatch(html, /\.on[a-z]+\s*=/i,
    'page markup contains no DOM0 event properties');
  assert.doesNotMatch(appTs, /\.on[a-z]+\s*=/i,
    'page-owned generated controls use addEventListener instead of DOM0 event properties');
  assert.match(appTs, /vaultGateForm\.addEventListener\('submit'/,
    'vault password form submission uses a standard event listener');
  assert.match(appTs, /bindModalCloseActions\(\)/,
    'modal close controls bind through the shared platform module');
  assert.doesNotMatch(html, /onclick="closeModal\('[^']+'\)"/,
    'direct modal close attributes have been removed');
  assert.match(appTs, /bindMenuToggleActions\(\)/,
    'menu toggles bind through the shared platform module');
  assert.match(appTs, /bindMenuItemActions\(\)/,
    'menu commands bind through the shared platform module');
  assert.doesNotMatch(html, /onclick="menuAction\(/,
    'menu commands are not encoded in inline handlers');
  const menuActions = [...doc.querySelectorAll('[data-menu-action]')]
    .map(element => element.getAttribute('data-menu-action'));
  assert.equal(menuActions.length, 49, 'the deduplicated menu action inventory stays complete');
  for (const action of new Set(menuActions)) {
    assert.ok(appTs.includes(`'${action}':`), `menu action ${action} has a registered callback`);
  }
  assert.doesNotMatch(html, /onclick="toggleMenu\('/,
    'menu toggles are not encoded in event attributes');
  assert.match(appTs, /bindCommanderPaneSortEvents\(\)/,
    'sortable headers bind through the shared platform module');
  assert.doesNotMatch(html, /onclick="togglePaneSort\('/,
    'sortable header clicks are not encoded in event attributes');
  assert.doesNotMatch(html, /onkeydown="if\(event\.key==='Enter'\|\|event\.key===' '\)/,
    'sortable header keyboard actions are not encoded in event attributes');
  assert.match(appTs, /bindCommanderEnterActions\(\)/,
    'path and quick-connect Enter actions bind through the shared platform module');
  assert.doesNotMatch(html, /onkeydown="if\(event\.key==='Enter'\)/,
    'path and quick-connect Enter actions are not encoded in event attributes');
  assert.match(appTs, /bindCliInputEvents\(\)/,
    'the CLI input binds through its shared controller');
  assert.match(appTs, /bindRemoteDesktopSelectionInputs\(\)/,
    'Remote Desktop host and port inputs bind through the typed controller');
  assert.doesNotMatch(html, /oninput="remoteDesktopSelectionChanged\(\)"/,
    'Remote Desktop host and port inputs are not encoded as inline handlers');
  const remoteDesktopSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'components', 'remote-desktop-ui.ts'), 'utf8');
  assert.match(remoteDesktopSource, /export function bindRemoteDesktopSelectionInputs/);
  assert.match(remoteDesktopSource, /export function bindRemoteDesktopChangeActions/);
  assert.match(appTs, /bindRemoteDesktopChangeActions\(\)/,
    'Remote Desktop tab, kind, and XFCE changes use typed listeners');
  assert.doesNotMatch(html, /onchange="remoteDesktop(?:SelectionChanged|KindChanged)\(\)"/);
  assert.match(appTs, /bindSiteTunnelCredentialInputs\(\)/,
    'Site Manager tunnel credentials bind through the typed controller');
  assert.doesNotMatch(html, /oninput="siteTunnelError = ''"/,
    'tunnel error clearing is not encoded in inline handlers');
  const siteManagerSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'components', 'site-manager.ts'), 'utf8');
  assert.match(siteManagerSource, /export function bindSiteTunnelCredentialInputs/);
  assert.match(siteManagerSource, /function onSiteTunnelCredentialInput\(\): void/);
  assert.match(appTs, /bindSharedInputActions\(\)/,
    'remaining shared page input actions bind through the typed event module');
  assert.equal(doc.querySelectorAll('[oninput]').length, 0,
    'no static inline input handlers remain');
  const inputActionSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'platform', 'input-action-events.ts'), 'utf8');
  assert.match(inputActionSource, /export function bindInputActionEvents/);
  assert.match(appTs, /bindSharedChangeActions\(\)/,
    'shared page change actions bind through the typed event module');
  assert.match(appTs, /bindCommanderShellActions\(\)/,
    'Commander shell and pane actions use delegated listeners');
  assert.match(appTs, /bindCommonDialogActions\(\)/,
    'common workspace, preference, and help dialog actions use delegated listeners');
  assert.match(appTs, /bindConnectionSecurityDialogActions\(\)/,
    'Site Manager and security dialog actions use delegated listeners');
  assert.match(appTs, /bindRemoteDesktopAndTerminalActions\(\)/,
    'Remote Desktop, terminal, and viewer controls use delegated listeners');
  assert.match(appTs, /bindTransferBackupAndProtocolDialogActions\(\)/,
    'backup, transfer, host-key, and protocol dialog actions use delegated listeners');
  assert.match(appTs, /bindEditingAndSearchDialogActions\(\)/,
    'synchronization, editor, search, and custom-command actions use delegated listeners');
  const clickActions = [...doc.querySelectorAll('[data-click-action]')]
    .map(element => element.getAttribute('data-click-action'));
  for (const action of new Set(clickActions)) {
    assert.ok(appTs.includes(`'${action}':`), `click action ${action} has a registered callback`);
  }
  const clickActionSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'platform', 'click-action-events.ts'), 'utf8');
  assert.match(clickActionSource, /export function bindClickActionEvents/);
  assert.match(clickActionSource, /root\.addEventListener\('click', onClick\)/);
  assert.equal(doc.querySelectorAll('[onchange]').length, 0,
    'no static inline change handlers remain');
  const changeActionSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'platform', 'change-action-events.ts'), 'utf8');
  assert.match(changeActionSource, /export function bindChangeActionEvents/);
  assert.equal(doc.querySelectorAll('[onkeydown]').length, 0,
    'no static keydown handlers remain inline');
  assert.doesNotMatch(html, /onchange="markDirty\(\)"/,
    'editor format changes are not encoded as inline handlers');
  const editorSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'components', 'editor-modal.ts'), 'utf8');
  assert.match(editorSource, /editorFormatChangeDocument\.addEventListener\('change', onEditorFormatChange\)/,
    'editor format changes are delegated by the typed editor controller');
  const syncSource = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'components', 'synchronization.ts'), 'utf8');
  assert.doesNotMatch(syncSource, /onclick\s*=/,
    'synchronization controls must use registered listeners, not generated handler markup');
  const queueRenderer = appTs.slice(appTs.indexOf('async function refreshQueue()'), appTs.indexOf('function renderPendingConflicts()'));
  assert.ok(queueRenderer.length > 0, 'queue renderer source was found');
  assert.doesNotMatch(queueRenderer, /onclick\s*=/,
    'task-specific queue controls must use DOM listeners, not interpolated handlers');
  doc.defaultView?.close();
});

test('the page gates each Android-only bridge on the capability it needs', async () => {
  // The page asks the bundle what this host can do instead of probing the
  // native bridge at each call site. A bridge that is not offered here is one
  // the host cannot serve, and the difference is explained rather than hidden.
  // Windows may check out the page with CRLF; structural checks use LF offsets.
  const html = fs.readFileSync(path.join(repoRoot, 'ui', 'web', 'index.html'), 'utf8')
    .replace(/\r\n?/g, '\n');
  const appTs = fs.readFileSync(path.join(repoRoot, 'ui', 'src', 'app.ts'), 'utf8')
    .replace(/\r\n?/g, '\n');
  const propsTs = fs.readFileSync(
    path.join(repoRoot, 'ui', 'src', 'components', 'properties-and-remote-ops.ts'),
    'utf8',
  );
  const dropListenerTs = fs.readFileSync(
    path.join(repoRoot, 'ui', 'src', 'platform', 'native-drop-listener.ts'),
    'utf8',
  );
  const dropControllerTs = fs.readFileSync(
    path.join(repoRoot, 'ui', 'src', 'platform', 'native-drop-controller.ts'),
    'utf8',
  );
  const dropTargetTs = fs.readFileSync(
    path.join(repoRoot, 'ui', 'src', 'platform', 'drop-target.ts'),
    'utf8',
  );
  const paneDropEventsTs = fs.readFileSync(
    path.join(repoRoot, 'ui', 'src', 'platform', 'pane-drop-events.ts'),
    'utf8',
  );
  const combinedUi = `${html}\n${appTs}\n${propsTs}\n${dropListenerTs}\n${dropControllerTs}\n${paneDropEventsTs}`;
  assert.match(appTs, /function hostCaps\(\)/, 'the page asks the bundle for capabilities');
  assert.match(appTs, /typeof window\.SSHBossCore\.hostCapabilities !== 'function'/);
  assert.match(appTs, /hostDifferenceReason/);
  assert.match(appTs, /core && core\.createNativeDropController/,
    'the page constructs the shared native-drop workflow');
  assert.match(dropControllerTs, /resolveNativeDropSide\(/,
    'native drop pane selection stays in the typed controller');
  assert.match(dropTargetTs, /export function resolveNativeDropSide/);
  assert.match(appTs, /bindCommanderPaneEvents\(\)/,
    'the page binds Commander drop events through the typed platform helper');
  assert.match(paneDropEventsTs, /export function bindPaneDropEvents/);
  assert.doesNotMatch(html, /ondragover=|ondragleave=|ondrop=|oncontextmenu=/,
    'pane drag/drop and file context menus do not rely on inline event attributes');
  assert.doesNotMatch(appTs, /__TAURI_INTERNALS__|sshboss_biometric_/,
    'page code leaves native commands and event registration to the typed bridge');
  assert.doesNotMatch(html, /__TAURI_INTERNALS__|sshboss_biometric_/,
    'page markup leaves native commands and event registration to the typed bridge');

  // Folder grants, share hand-offs and the foreground service each read the
  // capability that names them, so a host without the bridge never calls it.
  const canGrantStart = appTs.indexOf('const canGrantFolders = () =>');
  const canGrantEnd = appTs.indexOf('\n\nfunction initLocalRootSwitcher', canGrantStart);
  assert.ok(canGrantStart >= 0 && canGrantEnd > canGrantStart, 'the SAF control is gated');
  const canGrant = appTs.slice(canGrantStart, canGrantEnd);
  assert.match(canGrant, /hostCaps\(\)/);
  assert.match(canGrant, /requestAndroidFolder/);
  assert.match(canGrant, /safTrees/);

  const { createPropertiesAndRemoteOpsController } = await import('#core');
  let consumed = false;
  const noShareCtrl = createPropertiesAndRemoteOpsController({
    $: () => null,
    t: s => s,
    tn: s => s,
    getLanguageTag: () => 'en',
    sideLabel: s => s,
    state: { focusPane: 'local', activeTab: 1, local: { path: '/', entries: [] }, remote: { path: '/' } },
    tabId: () => 1,
    activeTab: () => ({ id: 1, connected: true, is_local: false }),
    selectedNames: () => [],
    hostCaps: () => ({ shareIntents: false }),
    safGap: () => null,
    isSymlinkEntry: () => false,
    isBrokenEntry: () => false,
    formatBytes: () => '0 B',
    formatEntryDate: () => '',
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: s => String(s),
    addClientLog: () => {},
    switchTab: () => {},
    refreshQueue: () => {},
    refreshPanes: async () => {},
    apiGet: async (): Promise<any> => ({}),
    apiPost: async (): Promise<any> => { consumed = true; return { success: true }; },
    win: { __TAURI_INTERNALS__: { invoke: async () => ({}) } },
  });
  assert.equal(await noShareCtrl.queueSharedFiles({ id: 'offer-1' }), false);
  assert.equal(consumed, false, 'shareIntents:false prevents /api/shell/consume');

  const foreground = appTs.match(/function foregroundService\(\) \{[\s\S]*?\n\}/);
  assert.ok(foreground, 'the foreground service is started from the queue');
  assert.match(foreground[0], /foregroundTransfers/);
  assert.match(appTs, /syncForegroundService\(\);/, 'the queue drives the service');

  const drops = appTs.match(/function listenForNativeDrops\(\) \{[\s\S]*?\n\}/);
  assert.ok(drops, 'the native drop listener exists');
  assert.match(drops[0], /subscribeNativeFileDrops/);
  assert.match(drops[0], /hostCaps\(\)/);

  // Every capability the page asks about is one the bundle actually reports,
  // so a rename cannot leave the gate silently always-false.
  const caps = hostCapabilities(hostCapabilityContract.profiles.android);
  for (const name of ['safTrees', 'shareIntents', 'foregroundTransfers', 'nativeFileDrop', 'biometrics'] as const) {
    assert.equal(typeof caps[name], 'boolean', `${name} is reported`);
    assert.ok(combinedUi.includes(name), `${name} is consulted by the UI`);
  }
});

test('Built ui/dist/index.html boots inside Tauri IPC mode with zero HTTP calls', async () => {
  const distHtml = builtPageHtml(path.join(repoRoot, 'ui', 'dist'));
  const ipcCalls: { cmd: string; path: string }[] = [];

  const dom = new JSDOM(distHtml, {
    url: 'http://ipc.localhost/',
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = async () => {
        throw new Error('fetch() must never be called when Tauri IPC is active');
      };
      window.__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, args: any) => {
          ipcCalls.push({ cmd, path: args.envelope.path });
          const p = args.envelope.path;
          if (p === '/api/host/capabilities') {
            return { status: 200, payload: hostCapabilityContract.profiles.linux };
          }
          if (p === '/api/test-challenge') {
            return { status: 409, payload: { success: false, error: 'Verify host key', challenge: { tab: 7, fingerprint: 'SHA256:test' } } };
          }
          if (p === '/api/test-conflict') {
            return { status: 409, payload: { success: true, conflicts: ['file.txt'] } };
          }
          if (p === '/api/vault/status') {
            return { status: 200, payload: { success: true, vault: 'unlocked' } };
          }
          if (p === '/api/status') {
            return {
              status: 200,
              payload: { connected: false, active_tab: null, tabs: [], local_dir: 'C:\\Users\\Alice' },
            };
          }
          if (p.startsWith('/api/local/list')) {
            return {
              status: 200,
              payload: { path: 'C:\\Users\\Alice', entries: [{ name: 'Documents', size: 0, is_dir: true, permissions: 'drwx------', date: '' }] },
            };
          }
          if (p === '/api/preferences') {
            return { status: 200, payload: { confirm_overwrite: true, confirm_delete: true } };
          }
          if (p === '/api/sessions') {
            return { status: 200, payload: { sessions: [] } };
          }
          if (p === '/api/bookmarks') {
            return { status: 200, payload: { bookmarks: {} } };
          }
          if (p === '/api/workspaces') {
            return { status: 200, payload: { workspaces: {} } };
          }
          if (p === '/api/transfers') {
            return { status: 200, payload: { transfers: [] } };
          }
          return { status: 200, payload: {} };
        },
      };
    },
  });

  await new Promise((r) => setTimeout(r, 80));
  assert.equal(dom.window.SSHBossTransport.mode, 'tauri');
  assert.ok(ipcCalls.some((c) => c.cmd === 'sshboss_invoke' && c.path === '/api/host/capabilities'));
  assert.ok(ipcCalls.some((c) => c.cmd === 'sshboss_invoke' && c.path === '/api/status'));
  const challenge = await dom.window.api('/api/test-challenge', { method: 'POST', body: '{}' });
  assert.equal(challenge.success, false);
  assert.equal(challenge.challenge.fingerprint, 'SHA256:test');
  const conflict = await dom.window.api('/api/test-conflict', { method: 'POST', body: '{}' });
  assert.equal(conflict.success, false); // HTTP failure cannot claim success.
  assert.equal(conflict.conflicts[0], 'file.txt');
  dom.window.close();
});

/**
 * The queue adapter from the page, wired to the compiled shared drop-approval
 * module. It verifies the actual page-to-bundle boundary, not copied logic.
 */
function loadApprovalDecision(
  apiPost: (endpoint: string, payload: any) => Promise<object>,
  preferences: { confirm_overwrite?: boolean },
  confirm: (message: string) => boolean,
) {
  const appBundle = fs
    .readFileSync(path.join(repoRoot, 'ui', 'dist', 'sshboss-app.iife.js'), 'utf8')
    .replace(/\r\n/g, '\n');
  const adapter = appBundle.match(/async function queueWithOverwriteDecision\([^)]*\) \{[\s\S]*?\n  \}\n/);
  assert.ok(adapter, 'a pane transfer uses the shared queue approval adapter');
  assert.match(adapter[0], /SSHBossCore\.queueWithOverwriteDecision/);
  return new Function(
    'window',
    'apiPost',
    'preferences',
    'confirm',
    't',
    `${adapter[0]}; return queueWithOverwriteDecision;`,
  )({ SSHBossCore: { queueWithOverwriteDecision } }, apiPost, preferences, confirm, (message: string) => message);
}

test('drop approvals leave retained conflicts for the queue instead of prompting', async () => {
  let sends = 0;
  let confirmations = 0;
  const outcome = {
    queued: 0,
    failed: [],
    result: {
      pending_conflict_operation: { id: 'queued-drop-1' },
      ftp_rename_risk: true,
      conflicts: ['existing.txt'],
    },
    payload: {},
    endpoint: '/api/transfer/drop',
  };
  const actual = await applyDropApprovals(async () => {
    sends += 1;
    return outcome;
  }, {
    confirm: () => { confirmations += 1; return true; },
    t: message => message,
  });
  assert.equal(actual, outcome);
  assert.equal(sends, 1);
  assert.equal(confirmations, 0);
});

test('directory move risk is prompted with the shared transfer risk message', async () => {
  const prompts: string[] = [];
  const calls: any[] = [];
  const apiPost = async (_endpoint: string, payload: any) => {
    calls.push({ ...payload });
    return payload.accept_directory_move_risk
      ? { success: true }
      : { success: false, directory_move_risk: true, error: 'Directory move requires confirmation' };
  };
  const handler = loadApprovalDecision(apiPost, {}, (message: string) => {
    prompts.push(message);
    return true;
  });
  const result = await handler('/api/transfer/move', { names: ['tree'] }, []);
  assert.equal(result.success, true);
  assert.equal(prompts.length, 1);
  assert.match(prompts[0], /not transactional/);
  assert.deepEqual(calls[0], { names: ['tree'] });
  assert.deepEqual(calls[1], { names: ['tree'], accept_directory_move_risk: true });

  // Refusing the prompt sends no further request and reports the server error.
  const declinedPrompts: string[] = [];
  const declinedCalls: any[] = [];
  const declinedHandler = loadApprovalDecision(
    async (_endpoint: string, payload: any) => {
      declinedCalls.push({ ...payload });
      return { success: false, directory_move_risk: true, error: 'Directory move requires confirmation' };
    },
    {},
    (message: string) => { declinedPrompts.push(message); return false; },
  );
  const declined = await declinedHandler('/api/transfer/move', { names: ['tree'] }, []);
  assert.equal(declined.success, false);
  assert.equal(declinedPrompts.length, 1);
  assert.equal(declinedCalls.length, 1);
});

test('overwrite confirmation forwards the original WebDAV conflict ETag', async () => {
  const calls: { endpoint: string; payload: any }[] = [];
  const apiPost = async (endpoint: string, payload: any) => {
    calls.push({ endpoint, payload });
    return calls.length === 1
      ? { success: false, conflicts: ['file.txt'], conflict_versions: { 'file.txt': '"original"' } }
      : { success: true };
  };
  const handler = loadApprovalDecision(apiPost, {}, () => true);
  assert.equal((await handler('/api/transfer/upload', { overwrite: 'ask' }, [])).success, true);
  assert.deepEqual(calls[1].payload, { overwrite: 'overwrite', conflict_versions: { 'file.txt': '"original"' } });
});

test('directory merge requires explicit approval and forwards only approved roots', async () => {
  const calls: any[] = [];
  const apiPost = async (_endpoint: string, payload: any) => {
    calls.push(payload);
    return calls.length === 1 ? { success: false, directory_conflicts: ['tree'] } : { success: true };
  };
  let confirmations = 0;
  const handler = loadApprovalDecision(apiPost, { confirm_overwrite: false }, () => { confirmations++; return true; });
  assert.equal((await handler('/api/transfer/upload', { names: ['tree', 'other'] }, [])).success, true);
  assert.equal(confirmations, 1);
  assert.deepEqual(calls[1].merge_directories, ['tree']);
});

test('WebDAV tree downloads separately confirm snapshot and merge risks', async () => {
  for (const accepted of [false, true]) {
    const calls: any[] = [];
    const apiPost = async (_endpoint: string, payload: any) => {
      calls.push({ ...payload });
      if (!payload.accept_directory_copy_risk) return { success: false, directory_copy_risk: true };
      if (!payload.merge_directories) return { success: false, directory_conflicts: ['tree'] };
      return { success: true };
    };
    const handler = loadApprovalDecision(apiPost, {}, () => accepted);
    const result = await handler('/api/transfer/download', { names: ['tree'] }, []);
    assert.equal(calls.length, accepted ? 3 : 1);
    if (accepted) {
      assert.equal(result.success, true);
      assert.equal(calls[2].accept_directory_copy_risk, true);
      assert.deepEqual(calls[2].merge_directories, ['tree']);
    }
  }
});

test('FTP uploads require risk confirmation and separately confirm existing files', async () => {
  const calls: any[] = [];
  let confirmations = 0;
  const apiPost = async (_endpoint: string, payload: any) => {
    calls.push({ ...payload });
    if (!payload.accept_ftp_rename_risk) return { success: false, ftp_rename_risk: true };
    if (!payload.overwrite) return { success: false, conflicts: ['file.txt'] };
    return { success: true };
  };
  const handler = loadApprovalDecision(apiPost, { confirm_overwrite: false }, () => { confirmations++; return true; });
  assert.equal((await handler('/api/transfer/upload', {}, [])).success, true);
  assert.equal(confirmations, 2);
  assert.equal(calls[1].accept_ftp_rename_risk, true);
  assert.equal(calls[2].overwrite, 'overwrite');
  const reject = loadApprovalDecision(apiPost, {}, () => false);
  const before = calls.length;
  await reject('/api/transfer/upload', {}, []);
  assert.equal(calls.length, before + 1);
});

test('same-session WebDAV move uses explicit move operation', async () => {
  const { createTransferAndPreferencesController } = await import('#core');
  const values: Record<string, any> = { remoteTransferDirectory: { value: '/archive' }, remoteTransferTarget: { value: 'tab:8' }, remoteTransferMask: { value: '' }, remoteTransferStatus: { textContent: '' } };
  let call: { path: string; payload: unknown } | undefined;
  const ctrl = createTransferAndPreferencesController({
    $: id => values[id] ?? null,
    t: s => s,
    state: { focusPane: 'remote', local: { path: '/' }, remote: { path: '/' } },
    tabId: () => 8,
    activeTab: () => ({ id: 8, connected: true }),
    selectedNames: () => ['data'],
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: s => String(s),
    formatBytes: () => '0 B',
    switchTab: () => {},
    refreshQueue: () => {},
    getScriptEditorValue: () => '',
    setScriptEditorValue: () => {},
    normalizeScriptText: s => s,
    apiGet: async (): Promise<any> => ({}),
    apiPost: async (path, payload): Promise<any> => { call = { path, payload }; return { success: true }; },
    initialRemoteTransferState: { tab: 8, names: ['data'], targets: [] },
  });
  await ctrl.runRemoteTransfer(true);
  assert.equal(call?.path, '/api/remote/transfer');
  assert.deepEqual(call?.payload, { tab: 8, names: ['data'], target: 'tab:8', directory: '/archive', filemask: '', operation: 'move' });
});

test('remote moves require separate confirmation for non-transactional and directory risks', async () => {
  const { createTransferAndPreferencesController } = await import('#core');
  const values: Record<string, any> = { remoteTransferDirectory: { value: '/archive' }, remoteTransferTarget: { value: 'tab:9' }, remoteTransferMask: { value: '' }, remoteTransferStatus: { textContent: '' } };
  const calls: any[] = []; let confirmations = 0;
  const post = async (_path: string, payload: any): Promise<any> => {
    calls.push({ ...payload });
    if (!payload.accept_cross_move_risk) return { success: false, cross_move_risk: true };
    if (!payload.accept_directory_move_risk) return { success: false, directory_move_risk: true };
    return { success: true };
  };
  const ctrl = createTransferAndPreferencesController({
    $: id => values[id] ?? null,
    t: s => s,
    state: { focusPane: 'remote', local: { path: '/' }, remote: { path: '/' } },
    tabId: () => 8,
    activeTab: () => ({ id: 8, connected: true }),
    selectedNames: () => ['data'],
    openModal: () => {},
    closeModal: () => {},
    toast: () => {},
    errorMessage: s => String(s),
    formatBytes: () => '0 B',
    switchTab: () => {},
    refreshQueue: () => {},
    getScriptEditorValue: () => '',
    setScriptEditorValue: () => {},
    normalizeScriptText: s => s,
    apiGet: async (): Promise<any> => ({}),
    apiPost: post,
    confirmDialog: () => { confirmations++; return true; },
    initialRemoteTransferState: { tab: 8, names: ['data'], targets: [] },
  });
  await ctrl.runRemoteTransfer(true);
  assert.equal(confirmations, 2);
  assert.equal(calls[1].accept_cross_move_risk, true);
  assert.equal(calls[2].accept_directory_move_risk, true);
  assert.equal(calls[2].accept_cross_move_risk, true);
});

test('SFTP remote copy requires explicit source-race confirmation', async () => {
  const { createTransferAndPreferencesController } = await import('#core');
  for (const accepted of [false, true]) {
    const values: Record<string, any> = { remoteTransferDirectory: { value: '/archive' }, remoteTransferTarget: { value: 'tab:9' }, remoteTransferMask: { value: '' }, remoteTransferStatus: { textContent: '' } };
    const calls: any[] = []; let confirmations = 0;
    const post = async (_path: string, payload: any): Promise<any> => {
      calls.push({ ...payload });
      return payload.accept_sftp_copy_risk ? { success: true } : { success: false, sftp_copy_risk: true, error: 'Confirmation required' };
    };
    const ctrl = createTransferAndPreferencesController({
      $: id => values[id] ?? null,
      t: s => s,
      state: { focusPane: 'remote', local: { path: '/' }, remote: { path: '/' } },
      tabId: () => 8,
      activeTab: () => ({ id: 8, connected: true }),
      selectedNames: () => ['tree'],
      openModal: () => {},
      closeModal: () => {},
      toast: () => {},
      errorMessage: s => String(s),
      formatBytes: () => '0 B',
      switchTab: () => {},
      refreshQueue: () => {},
      getScriptEditorValue: () => '',
      setScriptEditorValue: () => {},
      normalizeScriptText: s => s,
      apiGet: async (): Promise<any> => ({}),
      apiPost: post,
      confirmDialog: () => { confirmations++; return accepted; },
      initialRemoteTransferState: { tab: 8, names: ['tree'], targets: [] },
    });
    await ctrl.runRemoteTransfer(false);
    assert.equal(confirmations, 1);
    assert.equal(calls.length, accepted ? 2 : 1);
    if (accepted) assert.equal(calls[1].accept_sftp_copy_risk, true);
  }
});

test('WebDAV directory copy requires explicit non-snapshot confirmation', async () => {
  const { createTransferAndPreferencesController } = await import('#core');
  for (const accepted of [false, true]) {
    const values: Record<string, any> = { remoteTransferDirectory: { value: '/' }, remoteTransferTarget: { value: 'tab:9' }, remoteTransferMask: { value: '' }, remoteTransferStatus: { textContent: '' } };
    const calls: any[] = [];
    const post = async (_path: string, payload: any): Promise<any> => {
      calls.push({ ...payload });
      return payload.accept_directory_copy_risk ? { success: true } : { success: false, directory_copy_risk: true, error: 'Confirmation required' };
    };
    const ctrl = createTransferAndPreferencesController({
      $: id => values[id] ?? null,
      t: s => s,
      state: { focusPane: 'remote', local: { path: '/' }, remote: { path: '/' } },
      tabId: () => 8,
      activeTab: () => ({ id: 8, connected: true }),
      selectedNames: () => ['tree'],
      openModal: () => {},
      closeModal: () => {},
      toast: () => {},
      errorMessage: s => String(s),
      formatBytes: () => '0 B',
      switchTab: () => {},
      refreshQueue: () => {},
      getScriptEditorValue: () => '',
      setScriptEditorValue: () => {},
      normalizeScriptText: s => s,
      apiGet: async (): Promise<any> => ({}),
      apiPost: post,
      confirmDialog: () => accepted,
      initialRemoteTransferState: { tab: 8, names: ['tree'], targets: [] },
    });
    await ctrl.runRemoteTransfer(false);
    assert.equal(calls.length, accepted ? 2 : 1);
    if (accepted) assert.equal(calls[1].accept_directory_copy_risk, true);
  }
});

test('reconnect surfaces host-key challenges instead of reporting success', async () => {
  const appBundle = fs.readFileSync(path.join(repoRoot, 'ui/dist/sshboss-app.iife.js'), 'utf8').replace(/\r\n/g, '\n');
  const match = appBundle.match(/async function reconnectTab\(\) \{[\s\S]*?\n  \}\n/);
  assert.ok(match);
  const source = match[0];
  const challenge = { tab: 8, fingerprint: 'ssh-ed25519 SHA256:test' };
  let shown: unknown; let refreshes = 0; const toasts: string[] = [];
  const reconnect = new Function('activeTab', 'apiPost', 'toast', 't', 'refreshStatus', 'loadRemote', 'state', 'errorMessage', 'showHostKeyChallenge', `${source}; return reconnectTab;`)(
    () => ({ id: 8 }), async () => ({ success: false, error: 'Host key changed', challenge }),
    (message: string) => toasts.push(message), (s: string) => s, async () => { refreshes++; }, async () => {}, { remote: { path: '/' } }, (s: string) => s, (ch: unknown) => { shown = ch; });
  await reconnect();
  assert.equal(shown, challenge);
  assert.equal(refreshes, 1);
  assert.deepEqual(toasts, ['Host key changed']);
});

test('the touch shell is mounted from the shared bundle in every host', async () => {
  const { AppShell, isTouchLayout, mountAppShell } = await import(
    '#core'
  );

  assert.equal(typeof mountAppShell, 'function');
  assert.equal(typeof AppShell, 'function');

  // A coarse pointer or a narrow window is the touch layout; a wide, fine
  // pointer window is not. This is the same question the stylesheet asks.
  assert.equal(isTouchLayout({ matchMedia: () => ({ matches: true }), innerWidth: 1400 }), true);
  assert.equal(isTouchLayout({ matchMedia: () => ({ matches: false }), innerWidth: 420 }), true);
  assert.equal(isTouchLayout({ matchMedia: () => ({ matches: false }), innerWidth: 1400 }), false);
  assert.equal(isTouchLayout({}), false);

  const dom = new JSDOM(`<!doctype html><body>
    <div id="app"></div>
    <div class="commander-main"><div class="pane" id="localPane"></div><div class="pane" id="remotePane"></div></div>
    <nav id="nav"></nav><div id="bar"></div><div id="keys"></div>
    <table><tbody id="localFileList"></tbody></table>
  </body>`, { url: 'http://127.0.0.1:8080/' });
  const doc = pageDocument(dom);
  // A 375px phone viewport: the app runs in this, so the shell must build for it.
  Object.defineProperty(dom.window, 'innerWidth', { value: 375, configurable: true });
  const input: string[] = [];
  const selections: { pane: string; names: string[] }[] = [];
  const panes: string[] = [];
  const activated: string[] = [];

  const shell = new AppShell({
    rootElement: doc.getElementById('app'),
    bottomNavElement: doc.getElementById('nav'),
    swipeContainer: doc.querySelector('.commander-main'),
    extraKeysElement: doc.getElementById('keys'),
    paneLabel: (pane) => pane,
    onTerminalInput: (data) => input.push(data),
    onSelectionChange: (selection) => selections.push(selection),
    onPaneChange: (pane) => panes.push(pane),
    onPaneSelect: (pane) => activated.push(pane),
  });

  assert.equal(shell.touchLayout, true);
  // Four panes, drawn from the shared controller rather than by each host.
  assert.deepEqual(
    [...doc.querySelectorAll('#nav [data-pane]')].map((b) => b.dataset.pane),
    ['local', 'remote', 'queue', 'terminal'],
  );
  // Twelve extra keys, in the reviewed order, with the modifiers marked.
  assert.equal(doc.querySelectorAll('#keys .extra-key').length, 12);
  assert.equal(doc.querySelector('#keys .extra-key[data-extra-key="ctrl"]').getAttribute('aria-pressed'), 'false');

  // Bottom navigation drives the pane, and the page is told once.
  doc.querySelector('#nav [data-pane="remote"]').dispatchEvent(
    new dom.window.MouseEvent('click', { bubbles: true }),
  );
  assert.equal(shell.pane, 'remote');
  assert.deepEqual(panes, ['remote']);
  // The tap is also reported as an act, once, so a panel that is opened by
  // its tab rather than shown by it can act on every tap.
  assert.deepEqual(activated, ['remote']);
  // A pane change the page made itself is not echoed back to it.
  shell.syncPane('local');
  assert.deepEqual(panes, ['remote']);
  assert.deepEqual(activated, ['remote']);

  /* A tab tapped while it is already the selected pane is still an act.
   *
   * The Terminal tab is the case this exists for: it opens a window, closing
   * that window does not deselect the tab, and a controller that only reported
   * *changes* of pane left the tab working exactly once. A tap therefore
   * reports through onPaneSelect even when nothing moved. */
  doc.querySelector('#nav [data-pane="terminal"]').dispatchEvent(
    new dom.window.MouseEvent('click', { bubbles: true }),
  );
  doc.querySelector('#nav [data-pane="terminal"]').dispatchEvent(
    new dom.window.MouseEvent('click', { bubbles: true }),
  );
  assert.deepEqual(panes, ['remote', 'terminal'], 'only the move is a change');
  assert.deepEqual(activated, ['remote', 'terminal', 'terminal'], 'every tap is an act');

  // A latched Ctrl turns the next key into a control byte, and the key row
  // and the keyboard share the encoding.
  doc.querySelector('#keys .extra-key[data-extra-key="ctrl"]').dispatchEvent(
    new dom.window.MouseEvent('click', { bubbles: true }),
  );
  assert.equal(doc.querySelector('#keys [data-extra-key="ctrl"]').getAttribute('aria-pressed'), 'true');
  assert.equal(shell.transformTextInput('c'), '\x03');
  // The latch is spent, so the next key is literal again.
  assert.equal(shell.transformTextInput('c'), 'c');
  doc.querySelector('#keys .extra-key[data-extra-key="up"]').dispatchEvent(
    new dom.window.MouseEvent('click', { bubbles: true }),
  );
  assert.deepEqual(input, ['\x1b[A']);

  // A long press selects a row without covering the file list.
  const tbody = doc.getElementById('localFileList');
  tbody.innerHTML = '<tr data-name="a.txt"></tr><tr data-name="b.txt"></tr>';
  shell.refreshRows('local', tbody);
  const row = tbody.querySelector('tr[data-name="a.txt"]');
  row.dispatchEvent(new dom.window.MouseEvent('mousedown', { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 520));
  row.dispatchEvent(new dom.window.MouseEvent('mouseup', { bubbles: true }));
  assert.deepEqual(shell.selection('local'), ['a.txt']);
  assert.deepEqual(selections.at(-1), { pane: 'local', names: ['a.txt'] });
  row.classList.contains('selected-touch');

  shell.setSelection('local', ['a.txt', 'b.txt']);
  assert.deepEqual(shell.selection('local'), ['a.txt', 'b.txt']);
  shell.setSelection('local', []);
  assert.deepEqual(shell.selection('local'), []);

  shell.destroy();
  dom.window.close();
});

/** A transport for drops, which only ever post. */
function postOnly(post: (endpoint: string, payload?: any) => Promise<any>): TransportClient {
  const unused = async () => { throw new Error('a drop only posts'); };
  return { mode: 'tauri', request: unused, get: unused, post, subscribe: () => () => {} };
}

function makeNativeDropController(overrides: Partial<NativeDropControllerOptions> = {}) {
  return createNativeDropController({
    transport: () => postOnly(async () => ({ success: true })),
    state: () => ({ focusPane: 'remote', local: { path: '/home/me' }, remote: { path: '/srv/incoming' } }),
    activeTab: () => ({ connected: true, is_local: false }),
    tabId: () => 7,
    devicePixelRatio: () => 1,
    paneAt: () => null,
    autoOverwrite: () => false,
    confirm: () => true,
    t: message => message,
    tn: (singular, plural, count, values = {}) => (count === 1 ? singular : plural)
      .replace(/\{count\}/g, String(count))
      .replace(/\{reason\}/g, String(values.reason ?? '')),
    toast: () => {},
    switchToQueue: () => {},
    refreshQueue: () => {},
    refreshPanes: async () => {},
    ...overrides,
  });
}

test('native drop controller sends the selected local paths and refreshes that pane', async () => {
  const posts: unknown[] = [];
  const toasts: { message: string; isError: boolean | undefined }[] = [];
  const refreshed: string[] = [];
  let queueRefreshes = 0;
  const controller = makeNativeDropController({
    transport: () => postOnly(async (endpoint, payload) => {
      posts.push({ endpoint, payload });
      return { success: true };
    }),
    activeTab: () => null,
    toast: (message, isError) => toasts.push({ message, isError }),
    refreshPanes: async side => { refreshed.push(side); },
    refreshQueue: () => { queueRefreshes += 1; },
  });

  await controller.handle({ side: 'local', paths: ['/tmp/one.txt', '/tmp/two.txt'] });
  assert.deepEqual(posts, [{
    endpoint: '/api/local/drop',
    payload: {
      name: 'one.txt',
      relative_path: '',
      source_path: '/tmp/one.txt',
      source_paths: ['/tmp/one.txt', '/tmp/two.txt'],
      directories: [],
      source_kind: 'file',
      local_dir: '/home/me',
    },
  }]);
  assert.deepEqual(toasts, [{ message: 'Saved 2 desktop items to local directory.', isError: undefined }]);
  assert.deepEqual(refreshed, ['local']);
  assert.equal(queueRefreshes, 0);
  assert.equal(controller.busy, false);
});

test('native drop controller leaves remote disconnection and retained conflicts to the right UI', async () => {
  const calls: unknown[] = [];
  const toasts: { message: string; isError: boolean | undefined }[] = [];
  const toast = (message: string, isError?: boolean) => { toasts.push({ message, isError }); };
  let switchedToQueue = 0;
  let queueRefreshes = 0;
  let paneRefreshes = 0;
  let confirms = 0;
  const disconnected = makeNativeDropController({
    activeTab: () => null,
    transport: () => postOnly(async (...args) => { calls.push(args); return { success: true }; }),
    toast,
  });
  await disconnected.handle({ side: 'remote', paths: ['/tmp/file.txt'] });
  assert.deepEqual(toasts, [{ message: 'Not connected.', isError: true }]);
  assert.equal(calls.length, 0);

  const queued = makeNativeDropController({
    transport: () => postOnly(async (endpoint, payload) => {
      calls.push({ endpoint, payload });
      return {
        success: false,
        pending_conflict_operation: { id: 'drop-1' },
        ftp_rename_risk: true,
      };
    }),
    confirm: () => { confirms += 1; return true; },
    toast,
    switchToQueue: () => { switchedToQueue += 1; },
    refreshQueue: () => { queueRefreshes += 1; },
    refreshPanes: async () => { paneRefreshes += 1; },
  });
  await queued.handle({ side: 'remote', paths: ['/tmp/file.txt'] });
  assert.equal(calls.length, 1);
  assert.equal(confirms, 0, 'the queue owns the retained risk/conflict decision');
  assert.deepEqual(toasts.at(-1), { message: 'Waiting for overwrite decision in the queue.', isError: undefined });
  assert.equal(switchedToQueue, 1);
  assert.equal(queueRefreshes, 1);
  assert.equal(paneRefreshes, 0);
});

test('native drop controller serializes overlapping path drops', async () => {
  let resolvePost!: (reply: object) => void;
  const requests: unknown[] = [];
  const controller = makeNativeDropController({
    transport: () => postOnly((endpoint, payload) => {
      requests.push({ endpoint, payload });
      return new Promise(resolve => { resolvePost = resolve; });
    }),
  });
  const first = controller.handle({ side: 'local', paths: ['/tmp/first.txt'] });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(controller.busy, true);
  await controller.handle({ side: 'local', paths: ['/tmp/second.txt'] });
  assert.equal(requests.length, 1);
  resolvePost({ success: true });
  await first;
  assert.equal(controller.busy, false);
  assert.equal(requests.length, 1);
});

test('native drop pane resolution prefers explicit side and scales shell coordinates', () => {
  const hitTests: DropPointerPosition[] = [];
  const hitLocal = (position: DropPointerPosition): DropPane => {
    hitTests.push(position);
    return 'local';
  };
  assert.equal(resolveNativeDropSide({ side: 'remote', position: { x: 80, y: 40 } }, 'local', 2, hitLocal), 'remote');
  assert.equal(resolveNativeDropSide({ side: 'local' }, 'remote', 1, hitLocal), 'local');
  assert.equal(hitTests.length, 0, 'explicit side avoids unnecessary hit testing');

  assert.equal(resolveNativeDropSide(
    { position: { x: 240, y: 120 } },
    'remote',
    2,
    position => { hitTests.push(position); return 'remote'; },
  ), 'remote');
  assert.deepEqual(hitTests, [{ clientX: 120, clientY: 60 }]);

  assert.equal(resolveNativeDropSide(
    { position: { x: 10, y: 20 } },
    'local',
    0,
    position => { hitTests.push(position); return 'local'; },
  ), 'local');
  assert.deepEqual(hitTests.at(-1), { clientX: 10, clientY: 20 }, 'invalid scale defaults to one');

  const beforeInvalid = hitTests.length;
  assert.equal(resolveNativeDropSide(
    { position: { x: Number.NaN, y: 10 } },
    'local',
    2,
    hitLocal,
  ), 'local');
  assert.equal(hitTests.length, beforeInvalid, 'malformed positions fall back without hit testing');
  assert.equal(resolveNativeDropSide({ position: { x: 0, y: 0 } }, 'remote', 1, () => null), 'remote');
  assert.equal(resolveNativeDropSide(null, 'local', 1, hitLocal), 'local');
});

test('an operating-system drop names paths once and the queue answers once', async () => {
  // The desktop window and the Android share sheet hand over paths; a browser
  // hands over bytes. The request shape is what keeps them one behaviour, so it
  // is asserted directly instead of through a window that cannot drop.
  const requests: { endpoint: string; body: any }[] = [];
  const transport = postOnly(async (endpoint, body) => {
    requests.push({ endpoint, body });
    return { success: true, task_id: 't1' };
  });
  const items = normalizeDropPayload({
    paths: ['/home/me/report.txt', '/home/me/project', ''],
    directories: ['/home/me/project'],
  });
  assert.deepEqual(items, [
    { path: '/home/me/report.txt', isDirectory: false },
    { path: '/home/me/project', isDirectory: true },
  ]);

  // One request for the whole drop, into the remote panel of a tab, with the
  // folder of every directory named so the backend copies trees as trees.
  const request = dropRequest(items, { target: 'remote', directory: '/incoming', tab: 3 });
  assert.equal(request.endpoint, '/api/transfer/drop');
  assert.deepEqual(request.payload.source_paths, ['/home/me/report.txt', '/home/me/project']);
  assert.deepEqual(request.payload.directories, ['/home/me/project']);
  assert.equal(request.payload.remote_dir, '/incoming');
  assert.equal(request.payload.tab, 3);
  assert.equal(request.payload.name, 'report.txt');
  // Several items are not reported as one folder, whichever order they come in.
  assert.equal(request.payload.source_kind, 'file');

  const outcome = await dropPaths(transport, items, { target: 'remote', directory: '/incoming', tab: 3 });
  assert.equal(requests.length, 1, 'one drop is one request');
  assert.equal(outcome.queued, 2);
  assert.deepEqual(outcome.failed, []);
  assert.equal(requests[0].endpoint, '/api/transfer/drop');

  // The local panel is a different endpoint and carries no tab, and a refusal
  // keeps the backend's answer so the page can ask the same question it asks
  // for a byte drop.
  const local = dropRequest(items, { target: 'local', directory: '/home/me' });
  assert.equal(local.endpoint, '/api/local/drop');
  assert.equal(local.payload.local_dir, '/home/me');
  assert.equal(local.payload.tab, undefined);

  const refusing = postOnly(async () => ({ success: false, error: 'Destination exists', conflicts: ['project'] }));
  const refused = await dropPaths(refusing, items, { target: 'local', directory: '/home/me' });
  assert.equal(refused.queued, 0);
  assert.deepEqual(refused.result.conflicts, ['project']);
  assert.equal(refused.failed.length, 2);
  assert.equal(refused.failed[0].error, 'Destination exists');
  const nativeRefusing = postOnly(async () => {
    throw new TransportError('Destination exists', 409, {
      payload: { success: false, error: 'Destination exists', conflicts: ['project'], conflict_versions: { project: 'v1' } },
    });
  });
  const nativeRefused = await dropPaths(nativeRefusing, items, { target: 'local', directory: '/home/me' });
  assert.deepEqual(nativeRefused.result.conflicts, ['project']);
  assert.deepEqual(nativeRefused.result.conflict_versions, { project: 'v1' });

  // An approval is the same request plus one decision, which is what makes a
  // retry safe: nothing else about the drop changes.
  const approved = dropRequest(items, {
    target: 'local',
    directory: '/home/me',
    approvals: { overwrite: 'overwrite' },
  });
  assert.deepEqual(approved.payload, { ...local.payload, overwrite: 'overwrite' });

  // A drop that wrote some of its items says so, and the page reports the
  // same count the endpoint does instead of claiming the whole drop landed.
  const partial = postOnly(async () => ({ success: true, saved: ['report.txt'], refused: ["Cannot save 'project': denied"] }));
  const partly = await dropPaths(partial, items, { target: 'local', directory: '/home/me' });
  assert.equal(partly.queued, 1);
  assert.equal(partly.failed.length, 1);
  assert.match(partly.failed[0].error, /denied/);
  // A host that only refusals without a `saved` list still counts what landed.
  const counted = await dropPaths(
    postOnly(async () => ({ success: true, refused: ['nope'] })),
    items,
    { target: 'local', directory: '/home/me' },
  );
  assert.equal(counted.queued, 1);
  assert.equal(counted.failed.length, 1);

  // A path with a control character is not a drop, on either separator.
  assert.deepEqual(normalizeDropPayload({ paths: ['bad\u0000path'] }), []);
  assert.deepEqual(normalizeDropPayload('not a payload'), []);
  assert.deepEqual(normalizeDropPayload({ paths: 'nope' }), []);
  assert.equal(droppedLeafName('/home/me/project/'), 'project');
  assert.equal(droppedLeafName('C:\\Users\\me\\report.txt'), 'report.txt');
});

test('granted Android folders name the app-storage limitation per action', () => {
  const granted = 'content://com.android.externalstorage.documents/tree/primary%3ADownload';
  const document = granted + '/document/primary%3ADownload%2Fnote.txt';
  const leads: [action: SafLimitedAction, lead: string][] = [
    ['symlink', 'Creating symbolic links'],
  ];
  for (const [action, lead] of leads) {
    // The tree root and a document below it are limited alike.
    for (const path of [granted, document]) {
      const reason = safLimitationReason(action, path) ?? '';
      assert.ok(reason.startsWith(lead), `${action}: ${reason}`);
      assert.match(reason, /app storage/);
      assert.match(reason, /granted Android folder/);
    }
  }
  // chmod carries the bridge's own message, shared with the service refusal.
  assert.equal(
    safLimitationReason('permissions', document),
    'POSIX permissions do not exist on a granted Android folder.',
  );
  // A plain path is never limited, on either separator, whatever the action.
  for (const plain of ['/home/user/photos', 'C:\\Photos', '', null, undefined]) {
    for (const action of [...leads.map(([limited]) => limited), 'permissions'] as const) {
      assert.equal(safLimitationReason(action, plain), null, `${action} on ${plain}`);
    }
  }
  // An unknown action still fails closed with the generic limitation.
  assert.match(safLimitationReason('watch' as SafLimitedAction, granted) ?? '', /app storage/);
});

test('Android text selection inside inputs, logs, or active ranges never triggers a mobile pane swipe, and CodeMirror uses native selection on Android', async () => {
  const { AppShell } = await import('#core');
  const dom = new JSDOM(`<!doctype html><body>
    <div id="app">
      <div class="commander-main">
        <input id="localPath" value="/storage/emulated/0/Download" />
        <div id="logOutput"><div class="log-line"><span>selectable log text</span></div></div>
        <div id="editorHost" class="editor-host"></div>
      </div>
    </div>
    <nav id="nav"></nav><div id="bar"></div><div id="keys"></div>
  </body>`, {
    url: 'http://127.0.0.1:8080/',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const doc = pageDocument(dom);
  Object.defineProperty(dom.window, 'innerWidth', { value: 375, configurable: true });
  const panes: string[] = [];
  const shell = new AppShell({
    rootElement: doc.getElementById('app'),
    bottomNavElement: doc.getElementById('nav'),
    swipeContainer: doc.querySelector('.commander-main'),
    extraKeysElement: doc.getElementById('keys'),
    onPaneChange: (pane) => panes.push(pane),
  });

  // Dragging horizontally inside an input or #logOutput must NOT flip panes.
  for (const target of [doc.getElementById('localPath'), doc.querySelector('#logOutput span')]) {
    const ts: TouchLikeEvent = new dom.window.Event('touchstart', { bubbles: true });
    ts.touches = [{ clientX: 220, clientY: 30 }];
    target.dispatchEvent(ts);
    const te: TouchLikeEvent = new dom.window.Event('touchend', { bubbles: true });
    te.changedTouches = [{ clientX: 40, clientY: 30 }];
    target.dispatchEvent(te);
  }
  assert.deepEqual(panes, [], 'dragging inside selectable text controls does not switch panes');

  // Dragging while a DOM text selection is open must NOT flip panes either.
  const range = doc.createRange();
  range.selectNodeContents(doc.querySelector('#logOutput span'));
  const sel = dom.window.getSelection()!;
  sel.removeAllRanges();
  sel.addRange(range);
  const main = doc.querySelector('.commander-main');
  const tsSel: TouchLikeEvent = new dom.window.Event('touchstart', { bubbles: true });
  tsSel.touches = [{ clientX: 240, clientY: 80 }];
  main.dispatchEvent(tsSel);
  const teSel: TouchLikeEvent = new dom.window.Event('touchend', { bubbles: true });
  teSel.changedTouches = [{ clientX: 40, clientY: 80 }];
  main.dispatchEvent(teSel);
  assert.deepEqual(panes, [], 'adjusting an active DOM text selection does not switch panes');
  sel.removeAllRanges();

  // Once selection is cleared, swiping on .commander-main switches panes normally.
  const tsOk: TouchLikeEvent = new dom.window.Event('touchstart', { bubbles: true });
  tsOk.touches = [{ clientX: 240, clientY: 80 }];
  main.dispatchEvent(tsOk);
  const teOk: TouchLikeEvent = new dom.window.Event('touchend', { bubbles: true });
  teOk.changedTouches = [{ clientX: 40, clientY: 80 }];
  main.dispatchEvent(teOk);
  assert.deepEqual(panes, ['remote'], 'plain swipe outside text selection still switches panes');

  // Verify CodeMirror on Android omits drawSelection() so native teardrop handles work,
  // while desktop keeps drawSelection().
  Object.defineProperty(dom.window.navigator, 'userAgent', {
    value: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36',
    configurable: true,
  });
  dom.window.Range.prototype.getClientRects = () => [] as unknown as DOMRectList;
  dom.window.Range.prototype.getBoundingClientRect = () => ({ left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }) as DOMRect;
  const editorBundle = fs.readFileSync(new URL('../dist/sshboss-editor.iife.js', import.meta.url), 'utf8');
  dom.window.eval(editorBundle + '; window.SSHBossEditor = SSHBossEditor;');
  const editorHost = doc.getElementById('editorHost');
  const mounted = dom.window.SSHBossEditor.mount(editorHost, {
    value: 'hello android world',
    readOnly: true,
    languagePath: 'notes.txt',
  });
  assert.equal(
    editorHost.querySelector('.cm-selectionLayer'),
    null,
    'Android CodeMirror omits drawSelection layer so native WebView selection handles remain active',
  );
  mounted.destroy();

  const desktopDom = new JSDOM('<!doctype html><body><div id="host"></div></body>', {
    url: 'http://127.0.0.1:8080/',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  desktopDom.window.Range.prototype.getClientRects = () => [] as unknown as DOMRectList;
  desktopDom.window.Range.prototype.getBoundingClientRect = () => ({ left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }) as DOMRect;
  desktopDom.window.eval(editorBundle + '; window.SSHBossEditor = SSHBossEditor;');
  const desktopHost = pageDocument(desktopDom).getElementById('host');
  const desktopMounted = desktopDom.window.SSHBossEditor.mount(desktopHost, {
    value: 'hello desktop world',
    readOnly: true,
    languagePath: 'notes.txt',
  });
  assert.notEqual(
    desktopHost.querySelector('.cm-selectionLayer'),
    null,
    'Desktop CodeMirror retains drawSelection layer',
  );
  desktopMounted.destroy();
  desktopDom.window.close();

  shell.destroy();
  dom.window.close();
});

test('LocalRootSwitcher forwards active tab id and AppShell detaches swipe on desktop layouts', async () => {
  const { LocalRootSwitcher, mountAppShell } = await import('#core');

  const dom = new JSDOM(`<!doctype html><body>
    <select id="rootSelect"></select>
    <div id="app">
      <div class="commander-main">
        <div class="pane active" id="localPane" data-shell-pane="local"><div class="file-table-container"></div></div>
        <div class="pane" id="remotePane" data-shell-pane="remote"><div class="file-table-container"></div></div>
      </div>
    </div>
  </body>`, { url: 'http://127.0.0.1:8080/' });
  const doc = pageDocument(dom);

  const requestedUrls: string[] = [];
  let activeTabId: number | null = 42;
  const switcher = new LocalRootSwitcher({
    transport: {
      mode: 'tauri',
      async get(url: string): Promise<any> {
        requestedUrls.push(url);
        if (url === '/api/local/roots') {
          return {
            roots: [
              { path: 'C:\\', label: 'C:\\', kind: 'drive', read_only: false },
              { path: 'D:\\', label: 'D:\\', kind: 'drive', read_only: false },
            ],
          };
        }
        return { path: 'D:\\', entries: [] };
      },
      async post(): Promise<any> { return {}; },
      async request(): Promise<any> { return {}; },
      subscribe: () => () => {},
    },
    selectElement: doc.getElementById<HTMLSelectElement>('rootSelect'),
    getTabId: () => activeTabId,
    onNavigate: () => {},
  });

  await switcher.refreshRoots('C:\\Users');
  const select = doc.getElementById('rootSelect');
  select.value = 'D:\\';
  select.dispatchEvent(new dom.window.Event('change'));
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(
    requestedUrls.includes('/api/local/list?path=D%3A%5C&tab=42'),
    `expected active tab parameter in ${JSON.stringify(requestedUrls)}`,
  );

  activeTabId = null;
  select.value = 'C:\\';
  select.dispatchEvent(new dom.window.Event('change'));
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(
    requestedUrls.includes('/api/local/list?path=C%3A%5C'),
    `expected no tab parameter when offline in ${JSON.stringify(requestedUrls)}`,
  );

  // Desktop layout (1400px, fine pointer): mouse drag inside .commander-main must NOT flip panes.
  Object.defineProperty(dom.window, 'innerWidth', { value: 1400, configurable: true });
  dom.window.matchMedia = () => ({ matches: false }) as MediaQueryList;
  const switchedPanes: string[] = [];
  const shell = mountAppShell({
    rootElement: doc.getElementById('app'),
    swipeContainer: doc.querySelector('.commander-main'),
    onPaneChange: (pane) => switchedPanes.push(pane),
  });
  assert.equal(shell.touchLayout, false);
  const localPane = doc.getElementById('localPane');
  localPane.dispatchEvent(new dom.window.MouseEvent('mousedown', { bubbles: true, clientX: 300, clientY: 80 }));
  dom.window.dispatchEvent(new dom.window.MouseEvent('mouseup', { bubbles: true, clientX: 40, clientY: 80 }));
  assert.deepEqual(switchedPanes, [], 'desktop mouse drags must not trigger mobile pane swipe');

  // Resize into mobile viewport (375px): touch swipe inside #localPane switches to remote!
  Object.defineProperty(dom.window, 'innerWidth', { value: 375, configurable: true });
  dom.window.dispatchEvent(new dom.window.Event('resize'));
  assert.equal(shell.touchLayout, true);
  const ts: TouchLikeEvent = new dom.window.Event('touchstart', { bubbles: true });
  ts.touches = [{ clientX: 260, clientY: 120 }];
  localPane.dispatchEvent(ts);
  const te: TouchLikeEvent = new dom.window.Event('touchend', { bubbles: true });
  te.changedTouches = [{ clientX: 40, clientY: 120 }];
  localPane.dispatchEvent(te);
  assert.deepEqual(switchedPanes, ['remote'], 'touch swipe inside #localPane switches pane on mobile');

  shell.destroy();
  dom.window.close();
});


import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';
import { createRemoteDesktopController, RdpServiceViewer } from '#core';
import type { RdpServiceApi, RemoteDesktopTabLike } from '#core';
import { fakeContext, pageDocument } from './support/page.ts';

/** A request the controller made: its path, and the body of a POST. */
type ApiCall = [path: string, body?: any];

const tick = () => new Promise(resolve => setTimeout(resolve, 15));
function setup(api: RdpServiceApi, session: RemoteDesktopTabLike['session'] = {protocol: 'ssh', host: 'desktop.example'}) {
  const dom = new JSDOM(readFileSync(new URL('../web/index.html', import.meta.url), 'utf8'));
  const doc = pageDocument(dom);
  const $ = (id: string) => doc.getElementById(id);
  const errors: string[] = [], painted: number[][] = [];
  dom.window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
    createImageData: (w: number, h: number) => ({data: new Uint8ClampedArray(w * h * 4)}),
    putImageData: (image: ImageData) => painted.push([...image.data]),
  }));
  dom.window.SSHBossCore = {RdpServiceViewer};
  const controller = createRemoteDesktopController({
    $, t: key => key, state: {tabs: [{id: 7, name: 'test', session}]},
    hostCaps: () => ({platform: 'android'}), setScriptEditorValue() {}, getScriptEditorValue: () => '',
    normalizeScriptText: text => text, utf8ToBase64: text => text, openTerminal: async () => true,
    openModal: id => $(id).classList.add('open'), closeModal: id => $(id).classList.remove('open'),
    toast: (message, isError) => { if (isError) errors.push(message); }, errorMessage: (message, fallback) => `${fallback}: ${message}`,
    apiGet: api.get as (path: string) => Promise<any>,
    apiPost: api.post as (path: string, body?: Record<string, unknown>) => Promise<any>,
    win: dom.window as unknown as Window, doc,
  });
  $('remoteDesktopTab').innerHTML = '<option value="7">test</option>';
  $('remoteDesktopKind').value = 'rdp';
  $('remoteDesktopHost').value = '';
  $('remoteDesktopPort').value = '3389';
  return {dom, $, controller, errors, painted};
}

test('RDP opens from the primary desktop action, renders a frame and closes its own session', async () => {
  const calls: ApiCall[] = []; let frame = true;
  const api: RdpServiceApi = {
    async post(path, body) { calls.push([path, body]); return path === '/api/rdp/open' ? {success: true, generation: '3', unicode_input: true} : {success: true}; },
    async get() { if (!frame) return {success: true, frame: null}; frame = false; return {success: true, frame: {sequence: 1, width: 1, height: 1, offset: 0, total: 4, data: 'AQID/w==', complete: true}}; },
  };
  const s = setup(api);
  s.$('remoteDesktopTunnel').checked = true;
  await s.controller.launchRemoteDesktop();
  assert.equal(s.$('rdpViewerModal').classList.contains('open'), true);
  assert.equal(s.$('rdpViewerTarget').textContent, 'desktop.example:3389 · SSH');
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  s.$('rdpDomain').value = 'CORP'; s.$('rdpCaPem').value = 'trusted CA';
  s.$('rdpWidth').value = '1920'; s.$('rdpHeight').value = '1080';
  const opening = s.controller.connectBuiltinRdp();
  assert.equal(s.$('rdpPassword').value, '');
  await opening; await tick();
  assert.deepEqual(s.painted, [[1, 2, 3, 255]]);
  assert.equal(s.$('rdpViewerStatus').textContent, 'RDP desktop');
  assert.equal(s.$('rdpKeyboardBtn').hidden, false);
  assert.equal(s.$('rdpScrollBtn').hidden, false);
  s.controller.toggleRdpScrollMode();
  assert.equal(s.$('rdpScrollBtn').getAttribute('aria-pressed'), 'true');
  s.controller.toggleRdpRightClickMode();
  assert.equal(s.$('rdpScrollBtn').getAttribute('aria-pressed'), 'false');
  assert.equal(s.$('rdpRightClickBtn').hidden, false);
  assert.equal(s.$('rdpRightClickBtn').getAttribute('aria-pressed'), 'true');
  s.controller.toggleRdpRightClickMode();
  assert.equal(s.$('rdpRightClickBtn').getAttribute('aria-pressed'), 'false');
  s.controller.showRdpKeyboard();
  const field = s.$('rdpSurface').querySelector('textarea');
  assert.equal(s.dom.window.document.activeElement, field);
  field.value = 'Hello'; field.dispatchEvent(new s.dom.window.InputEvent('input', {bubbles: true}));
  await tick();
  assert.deepEqual(calls.find(([path, payload]) => path === '/api/rdp/input' && payload.event?.type === 'text')![1].event, {type: 'text', text: 'Hello'});
  const body = calls.find(([path]) => path === '/api/rdp/open')![1];
  assert.equal(body.host, 'desktop.example'); assert.equal(body.via_ssh, true);
  assert.equal(body.username, 'alice'); assert.equal(body.password, 'private');
  assert.equal(body.domain, 'CORP'); assert.equal(body.ca_pem, 'trusted CA');
  assert.equal(body.width, 1920); assert.equal(body.height, 1080);
  assert.equal(calls.some(([path]) => path === '/api/desktop/launch'), false);
  s.controller.closeBuiltinRdp(); await tick();
  assert.equal(s.$('rdpViewerModal').classList.contains('open'), false);
  assert.equal(s.$('rdpCaPem').value, '');
  assert.equal(calls.filter(([path]) => path === '/api/rdp/close').length, 1);
  assert.deepEqual(s.errors, []); s.dom.window.close();
});

test('RDP port range validation is delegated to the service', async () => {
  const calls: ApiCall[] = [];
  const api: RdpServiceApi = {
    async post(path, body) {
      calls.push([path, body]);
      return path === '/api/rdp/open' ? {success: false, error: 'Invalid RDP port.'} : {success: true};
    },
    async get() { throw new Error('unexpected'); },
  };
  const s = setup(api);
  s.$('remoteDesktopPort').value = '65536';
  s.controller.openBuiltinRdp();
  s.$('rdpUsername').value = 'alice';
  s.$('rdpPassword').value = 'private';
  await s.controller.connectBuiltinRdp();
  const request = calls.find(([path]) => path === '/api/rdp/open')!;
  assert.equal(request[1].port, 65536);
  assert.ok(s.errors.some(message => message.includes('Invalid RDP port.')));
  s.dom.window.close();
});

test('RDP rejects malformed dimensions before consuming credentials', async () => {
  const calls: string[] = [];
  const s = setup({async post(path) { calls.push(path); }, async get() { throw new Error('unexpected'); }});
  s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpWidth').value, '1024'); assert.equal(s.$('rdpHeight').value, '768');
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  for (const [width, height] of [['', '768'], ['1.5', '768']] as const) {
    s.$('rdpWidth').value = width; s.$('rdpHeight').value = height;
    await s.controller.connectBuiltinRdp();
    assert.match(s.errors.at(-1)!, /dimensions/); assert.deepEqual(calls, []);
    assert.equal(s.$('rdpPassword').value, 'private');
  }
  s.controller.closeBuiltinRdp(); s.dom.window.close();
});

test('RDP dimension policy is delegated to the service', async () => {
  const calls: ApiCall[] = [];
  const refusal = 'Invalid or excessive RDP desktop dimensions.';
  const api: RdpServiceApi = {
    async post(path, body) {
      calls.push([path, body]);
      return path === '/api/rdp/open' ? {success: false, error: refusal} : {success: true};
    },
    async get() { throw new Error('unexpected'); },
  };
  const s = setup(api);
  for (const [width, height] of [[0, 768], [8193, 1], [1920, 1200]]) {
    s.controller.openBuiltinRdp();
    s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
    s.$('rdpWidth').value = String(width); s.$('rdpHeight').value = String(height);
    await s.controller.connectBuiltinRdp();
  }
  const opens = calls.filter(([path]) => path === '/api/rdp/open').map(([, body]) => [body.width, body.height]);
  assert.deepEqual(opens, [[0, 768], [8193, 1], [1920, 1200]]);
  assert.ok(s.errors.some(message => message.includes(refusal)));
  s.dom.window.close();
});

test('saved RDP identity, security mode and bounded dimensions are used only for their own target', () => {
  const api: RdpServiceApi = {async post() { throw new Error('unexpected'); }, async get() { throw new Error('unexpected'); }};
  const saved = {protocol: 'rdp', host: 'desktop.example', port: 3389, username: 'alice', rdp_domain: 'CORP', rdp_security: 'tls', rdp_width: '1920', rdp_height: '1080'};
  const s = setup(api, saved); s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpUsername').value, 'alice'); assert.equal(s.$('rdpDomain').value, 'CORP');
  assert.equal(s.$('rdpWidth').value, '1920'); assert.equal(s.$('rdpHeight').value, '1080');
  assert.equal(s.$('rdpTlsOnly').checked, true);
  assert.equal(s.$('rdpPassword').value, ''); s.controller.closeBuiltinRdp();
  s.$('remoteDesktopHost').value = 'other.example'; s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpUsername').value, ''); assert.equal(s.$('rdpDomain').value, '');
  assert.equal(s.$('rdpWidth').value, '1024'); assert.equal(s.$('rdpHeight').value, '768');
  assert.equal(s.$('rdpTlsOnly').checked, false);
  s.controller.closeBuiltinRdp();
  s.$('remoteDesktopHost').value = ''; s.$('remoteDesktopPort').value = '3390'; s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpUsername').value, ''); assert.equal(s.$('rdpDomain').value, '');
  s.controller.closeBuiltinRdp(); s.dom.window.close();
  const invalid = setup(api, {...saved, rdp_width: '8192', rdp_height: '8192'});
  invalid.controller.openBuiltinRdp();
  assert.equal(invalid.$('rdpWidth').value, '1024'); assert.equal(invalid.$('rdpHeight').value, '768');
  invalid.controller.closeBuiltinRdp(); invalid.dom.window.close();
});

test('a saved RDP jump is selected and cannot be bypassed in the dialog', async () => {
  const calls: ApiCall[] = [];
  const api: RdpServiceApi = { async post(path, body) { calls.push([path, body]); return {success: true, generation: '3'}; },
    async get() { return {success: true, frame: null}; } };
  const s = setup(api, {protocol: 'rdp', host: 'desktop.example', port: 3389, tunnel: true});
  s.controller.openRemoteDesktop(7);
  assert.equal(s.$('remoteDesktopTunnel').checked, true);
  assert.equal(s.$('remoteDesktopTunnel').disabled, true);
  await s.controller.launchRemoteDesktop();
  assert.equal(s.$('rdpViewerTarget').textContent, 'desktop.example:3389 · SSH');
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  await s.controller.connectBuiltinRdp();
  assert.equal(calls.find(([path]) => path === '/api/rdp/open')![1].via_ssh, true);
  s.controller.closeBuiltinRdp(); s.dom.window.close();
});

test('the Android keyboard is not offered when the server lacks Unicode input', async () => {
  let frame = true;
  const api: RdpServiceApi = {
    async post(path) { return path === '/api/rdp/open' ? {success: true, generation: '4', unicode_input: false} : {success: true}; },
    async get() { if (!frame) return {success: true, frame: null}; frame = false; return {success: true, frame: {sequence: 1, width: 1, height: 1, offset: 0, total: 4, data: 'AQID/w==', complete: true}}; },
  };
  const s = setup(api); await s.controller.launchRemoteDesktop();
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  await s.controller.connectBuiltinRdp(); await tick();
  assert.equal(s.$('rdpKeyboardBtn').hidden, true);
  s.controller.showRdpKeyboard(); assert.equal(s.$('rdpSurface').querySelector('textarea'), null);
  s.controller.closeBuiltinRdp(); s.dom.window.close();
});

test('cancelling login clears the password and does not open a connection', () => {
  const calls: string[] = [];
  const s = setup({async post(path) { calls.push(path); }, async get() { throw new Error('unexpected'); }});
  s.controller.openBuiltinRdp(); s.$('rdpPassword').value = 'private';
  s.controller.closeBuiltinRdp();
  assert.equal(s.$('rdpPassword').value, ''); assert.deepEqual(calls, []);
  assert.equal(s.$('rdpViewerModal').classList.contains('open'), false); s.dom.window.close();
});

test('closing during connection cancels the matching attempt and ignores late success', async () => {
  const calls: ApiCall[] = []; let finish!: (reply: object) => void;
  const api: RdpServiceApi = {
    post(path, body) { calls.push([path, body]); return path === '/api/rdp/open' ? new Promise(resolve => { finish = resolve; }) : Promise.resolve({success: true, cancelled: true}); },
    async get() { throw new Error('unexpected poll'); },
  };
  const s = setup(api); s.controller.openBuiltinRdp();
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  const opening = s.controller.connectBuiltinRdp(); s.controller.closeBuiltinRdp();
  finish({success: true, generation: '8'}); await opening; await tick();
  assert.deepEqual(calls.map(([path]) => path), ['/api/rdp/open', '/api/rdp/cancel', '/api/rdp/close']);
  assert.equal(calls[0][1].request_id, calls[1][1].request_id);
  assert.equal(calls[2][1].generation, '8'); assert.deepEqual(s.errors, []); s.dom.window.close();
});

test('TLS-only RDP is an explicit per-connection choice and resets to NLA', async () => {
  const calls: ApiCall[] = [];
  const api: RdpServiceApi = {async post(path, body) { calls.push([path, body]); return path === '/api/rdp/open' ? {success: true, generation: '5'} : {success: true}; },
    async get() { return {success: true, frame: null}; }};
  const s = setup(api);
  s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpTlsOnly').checked, false);
  s.$('rdpTlsOnly').checked = true;
  s.$('rdpUsername').value = 'alice'; s.$('rdpPassword').value = 'private';
  await s.controller.connectBuiltinRdp();
  assert.equal(calls.find(([path]) => path === '/api/rdp/open')![1].tls_only, true);
  s.controller.closeBuiltinRdp();
  s.controller.openBuiltinRdp();
  assert.equal(s.$('rdpTlsOnly').checked, false);
  s.controller.closeBuiltinRdp(); s.dom.window.close();
});

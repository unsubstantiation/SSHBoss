import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { RdpServiceViewer } from '#core';
import type { RdpServiceApi } from '#core';
import { fakeContext, pageDocument } from './support/page.ts';

const tick = () => new Promise(resolve => setTimeout(resolve, 10));
const options = {tab: 7, host: 'desktop.example', username: 'user', password: 'secret', width: 2, height: 1};
/** A request the viewer made: its path, and the body of a POST. */
type ApiCall = [path: string, body?: any];

function setup(api: RdpServiceApi, onWarning?: (message: string) => void) {
  const dom = new JSDOM('<div id="viewer"></div>');
  const painted: number[][] = [], errors: Error[] = [];
  dom.window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
    createImageData: (width: number, height: number) => ({data: new Uint8ClampedArray(width * height * 4)}),
    putImageData: (image: ImageData) => painted.push([...image.data]),
  }));
  const viewer = new RdpServiceViewer(pageDocument(dom).getElementById('viewer'), api, 7, error => errors.push(error), undefined, undefined, onWarning);
  return {dom, viewer, painted, errors};
}
const chunk = (offset: number, data: number[], complete: boolean) => ({sequence: 3, width: 2, height: 1, offset, total: 8, data: Buffer.from(data).toString('base64'), complete});

test('RDP service chunks are assembled into a complete frame and input is forwarded', async () => {
  const calls: ApiCall[] = [], frames = [chunk(0, [1, 2, 3, 4], false), chunk(4, [5, 6, 7, 255], true)];
  const api: RdpServiceApi = {
    async post(path, body) { calls.push([path, body]); return path.endsWith('/open') ? {success: true, generation: '12'} : {success: true}; },
    async get(path) { calls.push([path]); return {success: true, frame: frames.shift() ?? null}; },
  };
  const s = setup(api);
  await s.viewer.open(options); await tick(); await tick();
  assert.deepEqual(s.painted, [[1, 2, 3, 4, 5, 6, 7, 255]]);
  assert.match(calls.find(([path]) => path.includes('sequence=3'))![0], /offset=4/);
  s.viewer.element.focus();
  s.viewer.element.dispatchEvent(new s.dom.window.KeyboardEvent('keydown', {code: 'KeyA', key: 'a', bubbles: true}));
  await tick();
  assert.equal(calls.find(([path]) => path === '/api/rdp/input')![1].generation, '12');
  s.viewer.close(); s.viewer.close(); await tick();
  assert.equal(calls.filter(([path]) => path === '/api/rdp/close').length, 1);
  assert.equal(s.errors.length, 0); s.dom.window.close();
});

test('a security warning in the open response is reported and the connection proceeds', async () => {
  const warnings: string[] = [];
  const api: RdpServiceApi = {
    async post(path) { return path.endsWith('/open') ? {success: true, generation: '1', security: 'rdp', security_warning: 'Standard RDP security is unencrypted.', route_warning: 'This connection bypasses the configured proxy, and connects directly.'} : {success: true}; },
    async get() { return {success: true, frame: chunk(0, [1, 2, 3, 4, 5, 6, 7, 255], true)}; },
  };
  const s = setup(api, message => warnings.push(message));
  await s.viewer.open(options); await tick(); await tick();
  assert.deepEqual(warnings, ['Standard RDP security is unencrypted.', 'This connection bypasses the configured proxy, and connects directly.']);
  assert.deepEqual(s.painted, [[1, 2, 3, 4, 5, 6, 7, 255]]);
  assert.equal(s.errors.length, 0); s.viewer.close(); s.dom.window.close();
});

test('no security warning is reported for an encrypted open', async () => {
  const warnings: string[] = [];
  const api: RdpServiceApi = {
    async post(path) { return path.endsWith('/open') ? {success: true, generation: '1', security: 'nla', security_warning: null, route_warning: null} : {success: true}; },
    async get() { return {success: true, frame: chunk(0, [1, 2, 3, 4, 5, 6, 7, 255], true)}; },
  };
  const s = setup(api, message => warnings.push(message));
  await s.viewer.open(options); await tick(); await tick();
  assert.deepEqual(warnings, []);
  assert.equal(s.errors.length, 0); s.viewer.close(); s.dom.window.close();
});

test('invalid or out-of-order frame chunks close the backend without painting', async () => {
  const calls: string[] = [], frames = [chunk(0, [1, 2, 3, 4], false), chunk(0, [5, 6, 7, 255], true)];
  const api: RdpServiceApi = { async post(path) { calls.push(path); return path.endsWith('/open') ? {success: true, generation: '1'} : {success: true}; }, async get() { return {success: true, frame: frames.shift()}; } };
  const s = setup(api); await s.viewer.open(options); await tick(); await tick();
  assert.deepEqual(s.painted, []); assert.equal(s.errors.length, 1);
  assert.match(s.errors[0].message, /Out-of-order/);
  assert.equal(calls.filter(path => path === '/api/rdp/close').length, 1); s.dom.window.close();
});

test('closing while open is pending closes a late successful service connection', async () => {
  const calls: ApiCall[] = []; let finish!: (reply: object) => void;
  const api: RdpServiceApi = { post(path, body) { calls.push([path, body]); return path.endsWith('/open') ? new Promise(resolve => { finish = resolve; }) : Promise.resolve({success: true}); }, async get() { throw new Error('poll after close'); } };
  const s = setup(api); const opening = s.viewer.open(options); s.viewer.close();
  finish({success: true, generation: '42'}); await opening; await tick();
  assert.deepEqual(calls.map(([path]) => path), ['/api/rdp/open', '/api/rdp/cancel', '/api/rdp/close']);
  assert.equal(calls[1][1].request_id, calls[0][1].request_id);
  assert.match(calls[0][1].request_id, /^[0-9a-f]{32}$/);
  assert.equal(calls[2][1].generation, '42'); assert.equal(s.errors.length, 0); s.dom.window.close();
});

test('failed input closes the service connection and reports the failure once', async () => {
  const calls: string[] = [];
  const api: RdpServiceApi = { async post(path) { calls.push(path); if (path.endsWith('/open')) return {success: true, generation: '1'}; if (path.endsWith('/input')) return {success: false, error: 'disconnected'}; return {success: true}; }, async get() { return {success: true, frame: chunk(0, [1, 2, 3, 4, 5, 6, 7, 255], true)}; } };
  const s = setup(api); await s.viewer.open(options); await tick();
  s.viewer.element.focus(); s.viewer.element.dispatchEvent(new s.dom.window.KeyboardEvent('keydown', {code: 'KeyA', key: 'a', bubbles: true}));
  await tick(); assert.equal(s.errors.length, 1); assert.match(s.errors[0].message, /disconnected/);
  assert.equal(calls.filter(path => path.endsWith('/close')).length, 1); s.dom.window.close();
});

test('closing a pending RDP connection requests cancellation without closing its tab', async () => {
  const calls: ApiCall[] = []; let finish!: (reply: object) => void;
  const api: RdpServiceApi = {
    post(path, body) {
      calls.push([path, body]);
      if (path.endsWith('/open')) return new Promise(resolve => { finish = resolve; });
      if (path.endsWith('/cancel')) { finish({success: false, error: 'cancelled'}); return Promise.resolve({success: true, cancelled: true}); }
      throw new Error('unexpected request');
    },
    async get() { throw new Error('poll after cancel'); },
  };
  const s = setup(api); const opening = s.viewer.open(options); s.viewer.close(); await opening;
  assert.deepEqual(calls.map(([path]) => path), ['/api/rdp/open', '/api/rdp/cancel']);
  assert.equal(calls[0][1].request_id, calls[1][1].request_id);
  assert.equal(s.errors.length, 0); s.dom.window.close();
});

test('a cancellation that overtakes open is retried for the same request', async () => {
  const cancels: unknown[] = []; let finish!: (reply: object) => void;
  const api: RdpServiceApi = {
    post(path, body) {
      if (path.endsWith('/open')) return new Promise(resolve => { finish = resolve; });
      if (path.endsWith('/cancel')) {
        cancels.push(body.request_id);
        if (cancels.length === 2) finish({success: false, error: 'cancelled'});
        return Promise.resolve({success: true, cancelled: cancels.length === 2});
      }
      throw new Error('unexpected request');
    },
    async get() { throw new Error('poll after cancel'); },
  };
  const s = setup(api); const opening = s.viewer.open(options); s.viewer.close();
  await Promise.race([opening, new Promise((_, reject) => setTimeout(() => reject(new Error('cancellation timed out')), 1000))]);
  assert.equal(cancels.length, 2); assert.equal(cancels[0], cancels[1]);
  assert.equal(s.errors.length, 0); s.dom.window.close();
});

test('the open reply reports whether the typed password was stored', async () => {
  const api: RdpServiceApi = {
    async post(path) { return path.endsWith('/open') ? {success: true, generation: '1', password_saved: true, password_save_error: null} : {success: true}; },
    async get() { return {success: true, frame: null}; },
  };
  const s = setup(api);
  assert.deepEqual(await s.viewer.open(options), {passwordSaved: true, passwordSaveError: null});
  assert.equal(s.errors.length, 0); s.viewer.close(); s.dom.window.close();
});

test('a password save error in the open reply is returned to the caller', async () => {
  const refusal = 'Unlock the local vault before saving the RDP password.';
  const api: RdpServiceApi = {
    async post(path) { return path.endsWith('/open') ? {success: true, generation: '1', password_saved: false, password_save_error: refusal} : {success: true}; },
    async get() { return {success: true, frame: null}; },
  };
  const s = setup(api);
  // The viewer opens; only the password save failed.
  assert.deepEqual(await s.viewer.open(options), {passwordSaved: false, passwordSaveError: refusal});
  assert.equal(s.errors.length, 0); s.viewer.close(); s.dom.window.close();
});

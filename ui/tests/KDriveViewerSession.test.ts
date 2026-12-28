import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { KDriveViewerSession } from '#core';
import type { KDriveViewerOptions, KDriveViewerTransport } from '#core';
import { fakeContext, pageDocument } from './support/page.ts';
import type { RecordedInput } from './support/page.ts';
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

function setup(options: KDriveViewerOptions = {}) {
  const dom = new JSDOM('<div id="view"></div>');
  const painted: { pixels: number[]; x: number; y: number }[] = [];
  const inputs: RecordedInput[] = [], resizes: number[][] = [], errors: string[] = [];
  let closes = 0, mainRequests = 0;
  const closeReasons: (boolean | undefined)[] = [];
  dom.window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
    createImageData: (w: number, h: number) => ({data: new Uint8ClampedArray(w*h*4)}),
    putImageData: (image: ImageData, x: number, y: number) => painted.push({pixels:[...image.data], x, y}),
  }));
  const transport: KDriveViewerTransport = {
    async sendInput(event) { inputs.push(event); },
    async resize(w, h) { resizes.push([w, h]); },
    close(failed) { closes++; closeReasons.push(failed); },
    async requestMainImage() { mainRequests++; }
  };
  const decoder: KDriveViewerOptions['decoder'] = { async decode(_b,w,h) { return {width:w,height:h,pixels:new Uint8ClampedArray(w*h*4).fill(42)}; } };
  const viewer = new KDriveViewerSession(pageDocument(dom).getElementById('view'), transport,
    {decoder,onError:e => errors.push(e.message),...options});
  function key(code: string, down: boolean) { viewer.element.dispatchEvent(new dom.window.KeyboardEvent(down ? 'keydown' : 'keyup', {code, key:code, bubbles:true, cancelable:true})); }
  return {dom, viewer, transport, painted, inputs, resizes, errors, key, closeReasons, get closes() {return closes;}, get mainRequests() {return mainRequests;}};
}
const region = {sourceId:0,sourceX:0,sourceY:0,x:0,y:0,width:2,height:1,data:Uint8Array.of(1)};
const main = () => ({type:'frame' as const,frame:{width:2,height:1,x:-1,y:-1,cacheId:0,windowId:0,regions:[region]}});

test('a main image enables captured input and paints the desktop', async () => {
  const s = setup(); s.viewer.element.focus(); s.key('KeyA', true); await tick();
  assert.equal(s.inputs.length, 0);
  await s.viewer.receive(main());
  assert.deepEqual(s.painted[0].pixels, Array(8).fill(42));
  s.viewer.element.focus(); s.key('KeyA', true); s.key('KeyA', false); await tick();
  assert.deepEqual(s.inputs.map(e => [e.code, e.down]), [['KeyA', true], ['KeyA', false]]);
  s.viewer.close(); s.viewer.close(); assert.equal(s.closes, 1); assert.deepEqual(s.closeReasons, [false]); s.dom.window.close();
});

test('input events serialize in order and transport failure closes the session', async () => {
  const s = setup(); await s.viewer.receive(main()); s.viewer.element.focus();
  let unblock!: () => void;
  const order: string[] = [];
  s.transport.sendInput = async (event: RecordedInput) => {
    if (event.code === 'KeyA') await new Promise<void>(resolve => { unblock = resolve; });
    order.push(`${event.code}:${event.down}`);
  };
  s.key('KeyA', true); s.key('KeyB', true);
  await tick();
  assert.deepEqual(order, []);
  unblock();
  await tick(); await tick();
  assert.deepEqual(order, ['KeyA:true', 'KeyB:true']);
  s.transport.sendInput = async () => { throw new Error('bridge closed'); };
  s.key('KeyC', true);
  await tick(); await tick();
  assert.equal(s.closes, 1);
  assert.deepEqual(s.closeReasons, [true]);
  s.dom.window.close();
});

test('reinitialize disables input until a fresh main image', async () => {
  const s = setup(); await s.viewer.receive(main());
  await s.viewer.receive({type:'reinitialize'}); assert.equal(s.mainRequests, 1);
  s.viewer.element.focus(); s.key('KeyA',true); await tick(); assert.equal(s.inputs.length, 0);
  await s.viewer.receive(main()); s.viewer.element.focus(); s.key('KeyB',true); await tick();
  assert.deepEqual(s.inputs.map(e => e.code), ['KeyB']); s.viewer.close(); s.dom.window.close();
});

test('bad or missed frames fail closed and notify once', async () => {
  const s = setup(); await s.viewer.receive(main());
  await assert.rejects(s.viewer.receive({type:'frame', frame:{...main().frame,x:0,y:0,cacheId:99,regions:[]}}));
  assert.equal(s.closes, 1); assert.deepEqual(s.closeReasons, [true]); assert.deepEqual(s.errors, ['The KDrive viewer session ended.']);
  await assert.rejects(s.viewer.receive(main()), /closed/);
  s.viewer.close(); assert.equal(s.closes, 1); s.dom.window.close();
});

test('queued messages retain their original bytes and cannot overtake a decode', async () => {
  let resolve!: () => void;
  const s = setup({decoder:{decode(bytes,w,h) { return new Promise(r => { resolve=() => r({width:w,height:h,pixels:new Uint8ClampedArray(w*h*4).fill(bytes[0])}); }); }}});
  const msg = main(); msg.frame.regions = [{...region,data:Uint8Array.of(7)}];
  const a = s.viewer.receive(msg);
  const b = s.viewer.receive({type:'deleted-frames',ids:[123]});
  msg.frame.regions[0].data[0] = 9;
  await tick(); resolve(); await Promise.all([a,b]);
  assert.deepEqual(s.painted[0].pixels, Array(8).fill(7));
  s.viewer.close(); s.dom.window.close();
});

test('closing while decoding prevents later painting', async () => {
  let resolve!: () => void;
  const s = setup({decoder:{decode(_bytes,w,h) { return new Promise(r => { resolve=() => r({width:w,height:h,pixels:new Uint8ClampedArray(w*h*4)}); }); }}});
  const pending = s.viewer.receive(main()); await tick(); s.viewer.close(); resolve();
  await assert.rejects(pending); assert.equal(s.painted.length, 0); assert.equal(s.closes, 1);
  s.dom.window.close();
});

test('resize enqueues geometry event and selection/cursor messages update state', async () => {
  const selections: [string, number][] = [];
  const s = setup({ onSelection: (text, sel) => selections.push([text, sel]) });
  s.dom.window.HTMLCanvasElement.prototype.toDataURL = () => 'data:image/png;base64,iVBORw0KGgo=';
  await s.viewer.receive(main());
  await s.viewer.resize(1280, 720);
  assert.deepEqual(s.resizes, [[1280, 720]]);
  await s.viewer.receive({
    type: 'cursor',
    cursor: { serial: 11, width: 1, height: 1, hotX: 0, hotY: 0, foreground: [255, 255, 255], background: [0, 0, 0], data: new Uint8Array([0, 0, 255, 255]) }
  });
  assert.match(s.viewer.element.style.cursor, /^url\(["']?data:image\/png;base64,iVBORw0KGgo=["']?\) 0 0, default$/);
  await s.viewer.receive({ type: 'deleted-cursors', ids: [11] });
  assert.equal(s.viewer.element.style.cursor, 'default');
  await s.viewer.receive({
    type: 'selection',
    selection: { selection: 0, format: 0, chunkSize: 5, first: true, last: false, compressedSize: 0, total: 10, data: new TextEncoder().encode('hello') }
  });
  await s.viewer.receive({
    type: 'selection',
    selection: { selection: 0, format: 0, chunkSize: 6, first: false, last: true, compressedSize: 0, total: 11, data: new TextEncoder().encode(' world') }
  });
  assert.deepEqual(selections, [['hello world', 0]]);
  s.viewer.close();
  s.dom.window.close();
});


test('clipboard chunks require a matching first chunk and selection', async () => {
  const selections: [string, number][] = [];
  const s = setup({onSelection: (text, sel) => selections.push([text, sel])});
  const chunk = (selection: number, first: boolean, last: boolean, data: string) => ({type:'selection' as const, selection: {
    selection, first, last, format:0, compressedSize:0, total:data.length, chunkSize:data.length,
    data:new TextEncoder().encode(data)
  }});
  await s.viewer.receive(chunk(0, false, true, 'orphan'));
  await s.viewer.receive(chunk(0, true, false, 'left'));
  await s.viewer.receive(chunk(1, false, true, 'wrong'));
  await s.viewer.receive(chunk(0, false, true, 'tail'));
  assert.deepEqual(selections, []);
  await s.viewer.receive(chunk(1, true, true, 'valid'));
  assert.deepEqual(selections, [['valid', 1]]);
  s.viewer.close(); s.dom.window.close();
});

test('closing interrupts a pending main-image request', async () => {
  const s = setup(); await s.viewer.receive(main());
  s.transport.requestMainImage = () => new Promise(() => {});
  const work = s.viewer.receive({type:'reinitialize'});
  await tick(); s.viewer.close();
  await assert.rejects(work, /closed/);
  assert.equal(s.closes, 1); s.dom.window.close();
});

test('too many pending messages closes the session instead of dropping a delta', async () => {
  let resolve!: () => void;
  const s = setup({decoder:{decode(_bytes,w,h) { return new Promise(r => { resolve=() => r({width:w,height:h,pixels:new Uint8ClampedArray(w*h*4)}); }); }}});
  const jobs = [s.viewer.receive(main())];
  await tick();
  for (let i=0;i<63;i++) jobs.push(s.viewer.receive({type:'keepalive'}));
  const overflow = s.viewer.receive({type:'keepalive'});
  // Attach rejection handlers before resolving the outstanding decode.
  const resultsPromise = Promise.allSettled([...jobs, overflow]);
  resolve();
  const results = await resultsPromise;
  assert.equal(results.length, 65);
  assert.ok(results.every(result => result.status === 'rejected'));
  assert.equal(s.closes, 1); assert.equal(s.errors.length, 1);
  s.dom.window.close();
});

test('service JSON reaches the renderer and malformed IPC closes the session', async () => {
  const s = setup();
  const encodedRegion = {...region, data:'AQID'};
  const message = {type:'frame', frame:{...main().frame, regions:[encodedRegion]}};
  await s.viewer.receiveIpc(message);
  assert.deepEqual(s.painted[0].pixels, Array(8).fill(42));
  encodedRegion.data = '!!!';
  await assert.rejects(s.viewer.receiveIpc(message), /Invalid KDrive viewer message/);
  assert.equal(s.closes,1); assert.equal(s.errors.length,1);
  s.dom.window.close();
});

test('touch input is inert until the main image and then sends pointer and button events', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 10, top: 20, right: 210, bottom: 120, width: 200, height: 100}) as DOMRect;
  const touch = (type: string, entries: [identifier: number, clientX: number, clientY: number][]) => {
    const event = new s.dom.window.Event(type, {bubbles: true, cancelable: true});
    Object.defineProperty(event, 'changedTouches', {value: entries.map(([identifier, clientX, clientY]) => ({identifier, clientX, clientY}))});
    s.viewer.element.dispatchEvent(event);
    return event;
  };
  assert.equal(touch('touchstart', [[1, 110, 70]]).defaultPrevented, false);
  assert.equal(s.inputs.length, 0);
  await s.viewer.receive({type:'frame', frame:{...main().frame, width:400, height:200}});
  assert.equal(touch('touchstart', [[1, 110, 70]]).defaultPrevented, true);
  touch('touchmove', [[1, 500, -20]]);
  touch('touchend', [[1, 500, -20]]);
  await tick();
  assert.deepEqual(s.inputs, [
    {type: 'button', down: true, button: 0, x: 200, y: 100},
    {type: 'pointer', x: 399, y: 0},
    {type: 'button', down: false, button: 0, x: 399, y: 0},
  ]);
  s.viewer.close(); s.dom.window.close();
});

test('the soft keyboard is inert until the main image and then sends committed text', async () => {
  const s = setup();
  assert.equal(s.viewer.supportsKeyboard, true);
  s.viewer.showKeyboard();
  assert.equal(s.dom.window.document.querySelector('textarea'), null);
  await s.viewer.receive(main());
  s.viewer.showKeyboard();
  const field = s.dom.window.document.querySelector('textarea')!;
  assert.equal(s.dom.window.document.activeElement, field);
  field.value = 'hello';
  field.dispatchEvent(new s.dom.window.InputEvent('input'));
  await tick();
  assert.deepEqual(s.inputs, [{type: 'text', text: 'hello'}]);
  s.viewer.close();
  assert.equal(s.dom.window.document.querySelector('textarea'), null);
  assert.equal(s.viewer.supportsKeyboard, false);
  s.dom.window.close();
});

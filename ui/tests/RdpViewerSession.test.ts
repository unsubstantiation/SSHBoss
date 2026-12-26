import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { RdpViewerSession } from '#core';
import type { RdpViewerTransport } from '#core';
import { fakeContext, pageDocument } from './support/page.ts';
import type { RecordedInput } from './support/page.ts';

const tick = () => new Promise(resolve => setTimeout(resolve, 0));
function setup() {
  const dom = new JSDOM('<div id="viewer"></div>');
  const frames: number[][] = [], events: RecordedInput[] = [], errors: Error[] = [];
  let closes = 0;
  dom.window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
    createImageData: (width: number, height: number) => ({data: new Uint8ClampedArray(width * height * 4)}),
    putImageData: (image: ImageData) => frames.push([...image.data]),
  }));
  const transport: RdpViewerTransport = {
    async sendInput(event) { events.push(event); },
    async resize(width, height) { events.push({type: 'resize', width, height}); },
    close() { closes++; },
  };
  const viewer = new RdpViewerSession(pageDocument(dom).getElementById('viewer'), transport, error => errors.push(error));
  const key = (type: string, code: string) => viewer.element.dispatchEvent(new dom.window.KeyboardEvent(type, {code, key: 'a', bubbles: true, cancelable: true}));
  return {dom, viewer, transport, frames, events, errors, key, get closes() { return closes; }};
}

test('RDP surface paints decoded full frames and captures input only after a frame', async () => {
  const s = setup();
  s.viewer.element.focus(); s.key('keydown', 'KeyA'); await tick();
  assert.equal(s.events.length, 0);
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(2, 3, 4, 255)});
  assert.deepEqual(s.frames, [[2, 3, 4, 255]]);
  s.viewer.element.focus(); s.key('keydown', 'KeyA'); s.key('keyup', 'KeyA');
  await s.viewer.resize(1280, 720);
  assert.deepEqual(s.events.map(event => event.type), ['key', 'key', 'resize']);
  assert.deepEqual(s.events.slice(0, 2).map(event => event.down), [true, false]);
  s.viewer.close(); s.viewer.close();
  assert.equal(s.closes, 1); assert.equal(s.dom.window.document.querySelector('canvas'), null);
  s.dom.window.close();
});

test('the local cursor is hidden only while the server pointer is drawn into the frame', () => {
  const s = setup();
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(1, 2, 3, 255), cursorHidden: true});
  assert.equal(s.viewer.element.style.cursor, 'none');
  s.viewer.receiveFrame({sequence: 2, width: 1, height: 1, pixels: Uint8Array.of(4, 5, 6, 255), cursorHidden: false});
  assert.equal(s.viewer.element.style.cursor, '');
  s.viewer.receiveFrame({sequence: 3, width: 1, height: 1, pixels: Uint8Array.of(7, 8, 9, 255)});
  assert.equal(s.viewer.element.style.cursor, '');
  assert.throws(
    () => s.viewer.receiveFrame({sequence: 4, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255), cursorHidden: 'yes' as unknown as boolean}),
    /cursor state/);
  s.dom.window.close();
});

test('older RDP full frames do not replace a newer screen', () => {
  const s = setup();
  s.viewer.receiveFrame({sequence: 3, width: 1, height: 1, pixels: Uint8Array.of(1, 2, 3, 255)});
  s.viewer.receiveFrame({sequence: 2, width: 1, height: 1, pixels: Uint8Array.of(4, 5, 6, 255)});
  assert.deepEqual(s.frames, [[1, 2, 3, 255]]);
  s.viewer.close(); s.dom.window.close();
});

test('invalid framebuffer closes the RDP session rather than showing partial data', () => {
  const s = setup();
  assert.throws(() => s.viewer.receiveFrame({sequence: 1, width: 2, height: 1, pixels: Uint8Array.of(1)}));
  assert.equal(s.frames.length, 0); assert.equal(s.closes, 1); assert.equal(s.errors.length, 1);
  assert.throws(() => s.viewer.receiveFrame({sequence: 2, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)}), /closed/);
  s.dom.window.close();
});

test('a failed input delivery closes the session and reports the error', async () => {
  const s = setup();
  s.transport.sendInput = async () => { throw new Error('connection lost'); };
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  s.viewer.element.focus(); s.key('keydown', 'KeyA'); await tick();
  assert.equal(s.closes, 1); assert.equal(s.errors[0].message, 'connection lost');
  s.dom.window.close();
});

test('a stalled backend cannot grow an unlimited input queue', async () => {
  const s = setup();
  s.transport.sendInput = () => new Promise(() => {});
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  s.viewer.element.focus();
  for (let i = 0; i < 257; i++) s.key('keydown', 'KeyA');
  assert.equal(s.closes, 1); assert.match(s.errors[0].message, /queue is full/);
  s.dom.window.close();
});

test('touch input sends one-finger taps and drags and releases a cancelled contact', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 10, top: 20, right: 210, bottom: 120, width: 200, height: 100}) as DOMRect;
  const touch = (type: string, entries: [identifier: number, clientX: number, clientY: number][]) => {
    const event = new s.dom.window.Event(type, {bubbles: true, cancelable: true});
    Object.defineProperty(event, 'changedTouches', {value: entries.map(([identifier, clientX, clientY]) => ({identifier, clientX, clientY}))});
    s.viewer.element.dispatchEvent(event);
    return event;
  };
  assert.equal(touch('touchstart', [[1, 110, 70]]).defaultPrevented, false);
  s.viewer.receiveFrame({sequence: 1, width: 400, height: 200, pixels: new Uint8Array(400 * 200 * 4)});
  assert.equal(touch('touchstart', [[1, 110, 70]]).defaultPrevented, true);
  touch('touchstart', [[2, 120, 80]]);
  touch('touchmove', [[1, 500, -20]]);
  touch('touchend', [[2, 120, 80]]);
  touch('touchcancel', [[1, 500, -20]]);
  await tick();
  assert.deepEqual(s.events, [
    {type: 'button', down: true, button: 0, x: 200, y: 100},
    {type: 'pointer', x: 399, y: 0},
    {type: 'button', down: false, button: 0, x: 399, y: 0},
  ]);
  s.viewer.close(); s.dom.window.close();
});

test('losing focus releases an active touch exactly once', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 0, top: 0, right: 10, bottom: 10, width: 10, height: 10}) as DOMRect;
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  const start = new s.dom.window.Event('touchstart', {bubbles: true, cancelable: true});
  Object.defineProperty(start, 'changedTouches', {value: [{identifier: 5, clientX: 5, clientY: 5}]});
  s.viewer.element.dispatchEvent(start);
  s.dom.window.dispatchEvent(new s.dom.window.Event('blur'));
  s.dom.window.dispatchEvent(new s.dom.window.Event('blur'));
  await tick();
  assert.deepEqual(s.events.map(event => event.down), [true, false]);
  s.viewer.close(); s.dom.window.close();
});


test('software keyboard sends committed Unicode text and editing keys in order', async () => {
  const s = setup();
  s.viewer.showKeyboard();
  assert.equal(s.dom.window.document.querySelector('textarea'), null);
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  s.viewer.showKeyboard();
  const field = s.dom.window.document.querySelector('textarea')!;
  assert.equal(s.dom.window.document.activeElement, field);
  field.dispatchEvent(new s.dom.window.CompositionEvent('compositionstart'));
  field.value = '中'; field.dispatchEvent(new s.dom.window.InputEvent('input', {isComposing: true}));
  await tick(); assert.equal(s.events.length, 0);
  field.value = '中文😀'; field.dispatchEvent(new s.dom.window.CompositionEvent('compositionend'));
  field.dispatchEvent(new s.dom.window.InputEvent('input'));
  field.dispatchEvent(new s.dom.window.InputEvent('beforeinput', {inputType: 'deleteContentBackward', cancelable: true}));
  field.dispatchEvent(new s.dom.window.KeyboardEvent('keydown', {key: 'Enter', code: 'Enter', cancelable: true}));
  await tick();
  assert.deepEqual(s.events.map(event => [event.type, event.text || event.code, event.down]), [
    ['text', '中文😀', undefined], ['key', 'Backspace', true], ['key', 'Backspace', false],
    ['key', 'Enter', true], ['key', 'Enter', false],
  ]);
  assert.equal(field.value, ''); s.viewer.close();
  assert.equal(s.dom.window.document.querySelector('textarea'), null); s.dom.window.close();
});

test('software keyboard bounds input without splitting Unicode pairs or partially sending controls', async () => {
  const s = setup();
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  s.viewer.showKeyboard(); const field = s.dom.window.document.querySelector('textarea')!;
  field.value = 'a'.repeat(31) + '😀b'; field.dispatchEvent(new s.dom.window.InputEvent('input'));
  await tick(); assert.deepEqual(s.events.map(event => event.text), ['a'.repeat(31), '😀b']);
  field.value = 'safe\x01unsafe'; field.dispatchEvent(new s.dom.window.InputEvent('input'));
  await tick(); assert.equal(s.events.length, 2); assert.equal(s.closes, 1); assert.equal(s.errors.length, 1);
  s.dom.window.close();
});

test('touching the desktop while using the software keyboard preserves focus and sends the click', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 0, top: 0, right: 10, bottom: 10, width: 10, height: 10}) as DOMRect;
  s.viewer.receiveFrame({sequence: 1, width: 1, height: 1, pixels: Uint8Array.of(0, 0, 0, 255)});
  s.viewer.showKeyboard();
  const field = s.dom.window.document.querySelector('textarea')!;
  const touch = (type: string) => {
    const event = new s.dom.window.Event(type, {bubbles: true, cancelable: true});
    Object.defineProperty(event, 'changedTouches', {value: [{identifier: 5, clientX: 5, clientY: 5}]});
    s.viewer.element.dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
  };
  touch('touchstart'); touch('touchend');
  assert.equal(s.dom.window.document.activeElement, field);
  field.value = 'hello'; field.dispatchEvent(new s.dom.window.InputEvent('input'));
  await tick();
  assert.deepEqual(s.events.map(event => [event.type, event.down, event.text]), [
    ['button', true, undefined], ['button', false, undefined], ['text', undefined, 'hello'],
  ]);
  // Repeated activation is a show operation, not a focus toggle.
  s.viewer.showKeyboard(); assert.equal(s.dom.window.document.activeElement, field);
  s.viewer.close(); s.dom.window.close();
});

test('touch scroll mode sends wheel motion without clicking and releases a drag when switched', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 0, top: 0, right: 100, bottom: 100, width: 100, height: 100}) as DOMRect;
  s.viewer.receiveFrame({sequence: 1, width: 100, height: 100, pixels: new Uint8Array(100 * 100 * 4)});
  const touch = (type: string, x: number, y: number) => {
    const event = new s.dom.window.Event(type, {bubbles: true, cancelable: true});
    Object.defineProperty(event, 'changedTouches', {value: [{identifier: 7, clientX: x, clientY: y}]});
    s.viewer.element.dispatchEvent(event);
    assert.equal(event.defaultPrevented, true);
  };
  touch('touchstart', 50, 70);
  s.viewer.setTouchScrollMode(true);
  touch('touchstart', 50, 70);
  touch('touchmove', 45, 40);
  touch('touchend', 45, 40);
  await tick();
  assert.deepEqual(s.events, [
    {type: 'button', down: true, button: 0, x: 50, y: 70},
    {type: 'button', down: false, button: 0, x: 50, y: 70},
    {type: 'scroll', x: 45, y: 40, deltaX: 5, deltaY: 30, deltaMode: 0},
  ]);
  s.viewer.setTouchScrollMode(false);
  touch('touchstart', 20, 20); touch('touchend', 20, 20);
  await tick(); assert.deepEqual(s.events.slice(-2).map(event => event.down), [true, false]);
  s.viewer.close(); s.dom.window.close();
});

test('right-click touch mode releases the original button when switching back', async () => {
  const s = setup();
  s.viewer.element.getBoundingClientRect = () => ({left: 0, top: 0, right: 10, bottom: 10, width: 10, height: 10}) as DOMRect;
  s.viewer.receiveFrame({sequence: 1, width: 10, height: 10, pixels: new Uint8Array(400)});
  const touch = (type: string, id: number) => {
    const event = new s.dom.window.Event(type, {bubbles: true, cancelable: true});
    Object.defineProperty(event, 'changedTouches', {value: [{identifier: id, clientX: 5, clientY: 5}]});
    s.viewer.element.dispatchEvent(event);
  };
  s.viewer.setTouchRightClickMode(true); touch('touchstart', 1);
  s.viewer.setTouchRightClickMode(false);
  touch('touchstart', 2); touch('touchend', 2);
  await tick();
  assert.deepEqual(s.events.map(event => [event.button, event.down]), [[2, true], [2, false], [0, true], [0, false]]);
  s.viewer.close(); s.dom.window.close();
});

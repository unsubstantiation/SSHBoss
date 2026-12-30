import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';

const appBundle = readFileSync(new URL('../dist/sshboss-app.iife.js', import.meta.url), 'utf8');
// Windows may check out the stylesheet with CRLF; structural checks use LF.
const css = readFileSync(new URL('../web/theme.css', import.meta.url), 'utf8')
  .replace(/\r\n?/g, '\n');
const plumbing = appBundle.slice(appBundle.indexOf('  function positionOpenMenu()'), appBundle.indexOf('  function menuAction'));

interface FakeRect {
  left: number;
  right: number;
  width: number;
  top: number;
  height: number;
  bottom: number;
}

test('an opened menu dropdown is shifted and capped inside the viewport', () => {
  const dom = new JSDOM(
    '<div class="menu-group"><button class="menu-item" id="trigger">Commands</button>' +
      '<div class="menu-dropdown" id="commandsMenu"><button>Item</button></div></div>',
    { runScripts: 'outside-only', pretendToBeVisual: true },
  );
  const { window } = dom;
  Object.defineProperty(window, 'visualViewport', {
    value: { width: 360, height: 640, addEventListener: () => {} },
  });
  Object.defineProperty(window, 'innerWidth', { value: 360, configurable: true });
  Object.defineProperty(window, 'innerHeight', { value: 640, configurable: true });
  window.$ = (id: string) => window.document.getElementById(id);
  window.eval(plumbing + '\nwindow.testToggleMenu = toggleMenu;');
  const dropdown = window.document.getElementById('commandsMenu') as HTMLElement;
  const trigger = window.document.getElementById('trigger') as HTMLElement;
  const stubRect = (rect: FakeRect) => {
    Object.defineProperty(dropdown, 'getBoundingClientRect', {
      configurable: true,
      value: () => ({ x: rect.left, y: rect.top, ...rect, toJSON: () => ({}) }),
    });
  };
  const openWith = (rect: FakeRect) => {
    stubRect(rect);
    window.testToggleMenu('commandsMenu', trigger);
    assert.equal(window.document.querySelector('.menu-group.open') !== null, true);
  };
  const close = () => window.testToggleMenu('commandsMenu', trigger);

  // Fits already: left alone, and the stylesheet height cap stands.
  openWith({ left: 20, right: 240, width: 220, top: 40, height: 180, bottom: 220 });
  assert.equal(dropdown.style.transform, '');
  assert.equal(dropdown.style.maxHeight, '');
  close();
  assert.equal(dropdown.style.transform, '');
  assert.equal(dropdown.style.maxHeight, '');

  // Opens near the right edge (a wrapped menu row at a large interface
  // scale): shifted left so its right edge sits 8px inside the window.
  openWith({ left: 250, right: 550, width: 300, top: 40, height: 180, bottom: 220 });
  assert.equal(dropdown.style.transform, 'translateX(-198px)');
  close();

  // A right-anchored menu wider than the space to its left: shifted right
  // so its left edge sits 8px inside the window.
  openWith({ left: -40, right: 260, width: 300, top: 40, height: 180, bottom: 220 });
  assert.equal(dropdown.style.transform, 'translateX(48px)');
  close();

  // On a lower wrapped row the height is capped at the space remaining
  // below the group, so the last options stay reachable by scrolling.
  openWith({ left: 20, right: 240, width: 220, top: 500, height: 200, bottom: 700 });
  assert.equal(dropdown.style.maxHeight, '132px');
  close();

  // Resizing (or a scale change) while open repositions against the new box.
  openWith({ left: 20, right: 240, width: 220, top: 40, height: 180, bottom: 220 });
  stubRect({ left: 250, right: 550, width: 300, top: 40, height: 180, bottom: 220 });
  window.dispatchEvent(new window.Event('resize'));
  assert.equal(dropdown.style.transform, 'translateX(-198px)');
  close();
  dom.window.close();
});

test('menu dropdowns and context menus are capped at the viewport width', () => {
  const dropdownRule = css.match(/\.menu-dropdown\s*\{[^}]*\}/s)?.[0] ?? '';
  assert.match(dropdownRule, /max-width:\s*calc\(100vw - var\(--space-3\) - var\(--space-3\)\)/);
  assert.match(dropdownRule, /min-width:\s*min\(224px,\s*calc\(100vw - var\(--space-3\) - var\(--space-3\)\)\)/);
  const contextRule = css.match(/\.log-context-menu\s*\{[^}]*\}/s)?.[0] ?? '';
  assert.match(contextRule, /max-width:\s*calc\(100vw - var\(--space-3\) - var\(--space-3\)\)/);
  assert.match(contextRule, /max-height:\s*calc\(100vh - var\(--space-3\) - var\(--space-3\)\)/);
  assert.match(contextRule, /overflow-y:\s*auto/);
});

test('mobile file actions fit narrow screens and form icon buttons are touch-sized', () => {
  const barAt = css.indexOf('.mobile-file-actions {\n    display: flex;');
  assert.ok(barAt > 0, 'the narrow-screen mobile file actions rule exists');
  const barBlock = css.slice(barAt, barAt + 900);
  assert.doesNotMatch(barBlock, /overflow-x/,
    'the eight actions flex to the screen width instead of scrolling');
  assert.match(barBlock, /\.mobile-file-actions \.action-btn \{[^}]*flex: 1 1 0/);
  assert.match(barBlock, /\.mobile-file-actions \.action-btn \{[^}]*min-width: 0/);
  assert.match(barBlock, /\.mobile-file-actions \.action-icon \{ font-size: 30px; \}/,
    'action icons are large in their buttons');
  assert.match(barBlock, /\.mobile-file-actions \.action-label \{ display: block; font-size: var\(--fs-base\);/,
    'action labels stay visible with the icons at every width');
  assert.doesNotMatch(css, /\.mobile-file-actions \.action-label \{ display: none; \}/,
    'labels are never dropped from the mobile action bar');
  assert.match(css, /\.keyfile-input-row \.btn-icon \{[^}]*min-width: var\(--control-lg\)/);
  assert.match(css, /\.keyfile-input-row svg \{ width: calc\(var\(--control-lg\) \* 0\.72\); height: calc\(var\(--control-lg\) \* 0\.72\);/,
    'form icon buttons scale their glyph with the button');
  assert.match(css, /--control-xs: calc\(24px/);
  assert.match(css, /--control-sm: calc\(28px/);
  assert.match(css, /--control-md: calc\(30px/);
  assert.match(css, /--control-lg: calc\(36px/);
});

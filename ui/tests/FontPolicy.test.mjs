import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEFAULT_TERMINAL_FONT_FAMILY,
  DEFAULT_TERMINAL_FONT_SIZE,
  TerminalRenderer,
} from '../dist/sshboss-core.mjs';

// Binary OpenType InterVariable.ttf 4.1 verification and theme.css font-family
// policy live in crates/sshboss-xtask/src/ui_build.rs (`check-font-policy`).
test('TerminalRenderer defaults to InterVariable and re-measures when document fonts finish loading', async () => {
  assert.equal(DEFAULT_TERMINAL_FONT_FAMILY, '"InterVariable"');

  let resolveFonts;
  const fontsReady = new Promise((resolve) => {
    resolveFonts = resolve;
  });
  let readyResolved = false;
  const seenFonts = [];
  const context = {
    font: '',
    fillStyle: '',
    textBaseline: '',
    setTransform() {},
    fillRect() {},
    fillText() {},
    measureText: (text) => {
      seenFonts.push(context.font);
      const perChar = readyResolved ? 7.4 : 9.2;
      return { width: text.length * perChar };
    },
  };
  const canvas = {
    className: '',
    width: 0,
    height: 0,
    style: {},
    setAttribute() {},
    getContext: () => context,
    addEventListener() {},
    removeEventListener() {},
    remove() {},
  };
  const reportedSizes = [];
  const container = {
    clientWidth: 80,
    clientHeight: 36,
    ownerDocument: { fonts: { ready: fontsReady } },
    appendChild() {},
  };

  const renderer = new TerminalRenderer({
    container,
    context: { createElement: () => canvas },
    onCellSize: (size) => reportedSizes.push(size),
  });

  assert.equal(seenFonts[0], `${DEFAULT_TERMINAL_FONT_SIZE}px "InterVariable"`);
  assert.equal(renderer.cellSize().width, 10);

  readyResolved = true;
  resolveFonts();
  await fontsReady;
  await Promise.resolve();

  assert.equal(renderer.cellSize().width, 8);
  assert.deepEqual(reportedSizes, [{ width: 8, height: Math.round(DEFAULT_TERMINAL_FONT_SIZE * 1.32) }]);
});

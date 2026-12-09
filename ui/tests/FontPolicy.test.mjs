import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  DEFAULT_TERMINAL_FONT_FAMILY,
  DEFAULT_TERMINAL_FONT_SIZE,
  TerminalRenderer,
} from '../dist/sshboss-core.mjs';

const testsDir = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(testsDir, '..');
const repoRoot = path.resolve(uiRoot, '..');

const INTER_4_1_SHA256 = '4989b125924991b90d05b2d16e0e388c48f7d5bb8b30539bbf9c755278d0ccaf';

function readOpenTypeWindowsNames(buf) {
  assert.equal(buf.subarray(0, 4).toString('hex'), '00010000', 'expected TrueType sfnt magic');
  const numTables = buf.readUInt16BE(4);
  let nameOffset = 0;
  for (let i = 0; i < numTables; i++) {
    const off = 12 + i * 16;
    if (buf.subarray(off, off + 4).toString('ascii') === 'name') {
      nameOffset = buf.readUInt32BE(off + 8);
      break;
    }
  }
  assert.ok(nameOffset > 0, 'OpenType name table missing');
  const count = buf.readUInt16BE(nameOffset + 2);
  const strBase = nameOffset + buf.readUInt16BE(nameOffset + 4);
  const names = new Map();
  for (let i = 0; i < count; i++) {
    const rec = nameOffset + 6 + i * 12;
    const platformId = buf.readUInt16BE(rec);
    const nameId = buf.readUInt16BE(rec + 6);
    const len = buf.readUInt16BE(rec + 8);
    const off = buf.readUInt16BE(rec + 10);
    if (platformId === 3 && !names.has(nameId)) {
      const raw = buf.subarray(strBase + off, strBase + off + len);
      let decoded = '';
      for (let j = 0; j + 1 < raw.length; j += 2) {
        decoded += String.fromCharCode(raw.readUInt16BE(j));
      }
      names.set(nameId, decoded);
    }
  }
  return names;
}

test('InterVariable.ttf 4.1 is bundled identically in source/gui/web and ui/dist', () => {
  const srcFont = fs.readFileSync(path.join(repoRoot, 'source', 'gui', 'web', 'InterVariable.ttf'));
  const distFont = fs.readFileSync(path.join(uiRoot, 'dist', 'InterVariable.ttf'));
  assert.equal(Buffer.compare(srcFont, distFont), 0, 'ui/dist/InterVariable.ttf must match source/gui/web/InterVariable.ttf');

  const digest = crypto.createHash('sha256').update(distFont).digest('hex');
  assert.equal(digest, INTER_4_1_SHA256, 'expected official Inter 4.1 InterVariable.ttf digest');

  const names = readOpenTypeWindowsNames(distFont);
  assert.equal(names.get(6), 'InterVariable');
  assert.match(names.get(5) ?? '', /^Version 4\.001\b/, 'OpenType version 4.001 corresponds to Inter 4.1');
});

test('theme.css and built bundles use InterVariable as the sole font family', () => {
  const srcCss = fs.readFileSync(path.join(repoRoot, 'source', 'gui', 'web', 'theme.css'), 'utf8');
  const distCss = fs.readFileSync(path.join(uiRoot, 'dist', 'theme.css'), 'utf8');
  assert.equal(srcCss, distCss);

  assert.match(distCss, /@font-face\s*\{[^}]*font-family:\s*"InterVariable"[^}]*src:\s*url\("\.\/InterVariable\.ttf"\)\s*format\("truetype"\)/s);
  assert.match(distCss, /--font-family:\s*"InterVariable"\s*;/);
  assert.match(distCss, /--font-mono:\s*"InterVariable"\s*;/);
  assert.match(distCss, /code,\s*pre,\s*kbd,\s*samp\s*\{\s*font-family:\s*var\(--font-family\)\s*;\s*\}/);

  for (const forbidden of [
    'Segoe UI',
    'Cascadia Code',
    'Consolas',
    'DejaVu Sans Mono',
    'SFMono-Regular',
    'Menlo',
    'BlinkMacSystemFont',
    '-apple-system',
    'system-ui',
    'ui-monospace',
    'sans-serif',
    'monospace',
  ]) {
    assert.ok(!distCss.includes(forbidden), `theme.css must not reference fallback font ${forbidden}`);
  }
});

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
  assert.equal(renderer.cellSize().width, 9);

  readyResolved = true;
  resolveFonts();
  await fontsReady;
  await Promise.resolve();

  assert.equal(renderer.cellSize().width, 7);
  assert.deepEqual(reportedSizes, [{ width: 7, height: Math.round(DEFAULT_TERMINAL_FONT_SIZE * 1.32) }]);
});

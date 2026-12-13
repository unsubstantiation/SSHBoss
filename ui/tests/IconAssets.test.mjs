import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = p => readFileSync(path.join(root, p));
const png = (p, w, h) => {
  const data = read(p);
  assert.deepEqual(data.subarray(0, 8), Buffer.from('89504e470d0a1a0a', 'hex'), p);
  assert.equal(data.readUInt32BE(16), w, p);
  assert.equal(data.readUInt32BE(20), h, p);
};

test('app icon assets are present for desktop, web and Android', () => {
  png('logo/sshboss-mark.png', 1024, 1024);
  png('ui/web/favicon.png', 64, 64);
  assert.deepEqual(read('debian/sshboss.png'), read('ui/web/favicon.png'));
  const svg = read('ui/web/icon.svg').toString();
  assert.equal(svg, read('debian/sshboss.svg').toString());
  const image = svg.match(/data:image\/png;base64,([A-Za-z0-9+/=]+)/);
  assert.ok(image, 'SVG contains self-contained icon artwork');
  assert.deepEqual(Buffer.from(image[1], 'base64').subarray(0, 8), Buffer.from('89504e470d0a1a0a', 'hex'));
  const conf = JSON.parse(read('crates/sshboss-tauri/tauri.conf.json'));
  assert.ok(conf.bundle.icon.includes('../../logo/sshboss-mark.png'));
  assert.ok(conf.bundle.icon.includes('icons/icon.ico'));
  const ico = read('crates/sshboss-tauri/icons/icon.ico');
  assert.equal(ico.readUInt16LE(0), 0);
  assert.equal(ico.readUInt16LE(2), 1);
  const sizes = Array.from({ length: ico.readUInt16LE(4) }, (_, i) => ico[6 + i * 16] || 256);
  for (const size of [16, 32, 48, 256]) assert.ok(sizes.includes(size), `ICO ${size}px`);
  const densities = { mdpi: 48, hdpi: 72, xhdpi: 96, xxhdpi: 144, xxxhdpi: 192 };
  for (const [density, size] of Object.entries(densities)) {
    const base = `crates/sshboss-tauri/icons/android/mipmap-${density}`;
    png(`${base}/ic_launcher.png`, size, size);
    png(`${base}/ic_launcher_round.png`, size, size);
    png(`${base}/ic_launcher_foreground.png`, size * 2.25, size * 2.25);
  }
  const adaptive = read('crates/sshboss-tauri/icons/android/mipmap-anydpi-v26/ic_launcher.xml').toString();
  assert.match(adaptive, /@mipmap\/ic_launcher_foreground/);
  assert.match(adaptive, /@color\/ic_launcher_background/);
});

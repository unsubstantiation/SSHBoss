import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (p: string) => readFileSync(path.join(root, p));
const png = (p: string, w: number, h: number) => {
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
  const conf = JSON.parse(read('crates/sshboss-tauri/tauri.conf.json').toString());
  assert.equal(
    conf.bundle.icon[0],
    'icons/icon.png',
    'first PNG in bundle.icon must stay <= 256x256 so Linux X11 _NET_WM_ICON fits inside Xorg BIG-REQUESTS'
  );
  assert.ok(conf.bundle.icon.includes('../../logo/sshboss-mark.png'));
  assert.ok(conf.bundle.icon.includes('icons/icon.ico'));
  png('crates/sshboss-tauri/icons/icon.png', 256, 256);
  for (const size of [16, 24, 32, 48, 128]) {
    png(`crates/sshboss-tauri/icons/${size}x${size}.png`, size, size);
  }
  const desktop = read('debian/sshboss.desktop').toString();
  assert.match(desktop, /^Icon=sshboss$/m);
  assert.match(desktop, /^StartupWMClass=sshboss$/m);
  const rules = read('debian/rules').toString();
  for (const size of ['16x16', '24x24', '32x32', '48x48', '64x64', '128x128', '256x256']) {
    assert.ok(rules.includes(`hicolor/${size}/apps/sshboss.png`), `debian/rules installs ${size}`);
  }
  assert.ok(rules.includes('DEBIAN/postinst'), 'debian/rules installs postinst icon-cache hook');
  assert.ok(rules.includes('DEBIAN/postrm'), 'debian/rules installs postrm icon-cache hook');
  const buildRs = read('crates/sshboss-tauri/build.rs').toString();
  for (const iconPath of conf.bundle.icon) {
    assert.ok(
      buildRs.includes(`cargo:rerun-if-changed=${iconPath}`),
      `build.rs tracks ${iconPath}`
    );
  }
  const ico = read('crates/sshboss-tauri/icons/icon.ico');
  assert.equal(ico.readUInt16LE(0), 0);
  assert.equal(ico.readUInt16LE(2), 1);
  const icoCount = ico.readUInt16LE(4);
  const entries = Array.from({ length: icoCount }, (_, i) => {
    const off = 6 + i * 16;
    const width = ico[off] || 256;
    const height = ico[off + 1] || 256;
    const planes = ico.readUInt16LE(off + 4);
    const bpp = ico.readUInt16LE(off + 6);
    const bytes = ico.readUInt32LE(off + 8);
    const imgOff = ico.readUInt32LE(off + 12);
    return { width, height, planes, bpp, bytes, imgOff };
  });
  for (const size of [16, 24, 32, 48, 64, 128, 256]) {
    const entry = entries.find(e => e.width === size && e.height === size);
    assert.ok(entry, `ICO ${size}px`);
    assert.equal(entry.planes, 1, `ICO ${size}px planes`);
    assert.equal(entry.bpp, 32, `ICO ${size}px bpp`);
    const frame = ico.subarray(entry.imgOff, entry.imgOff + entry.bytes);
    if (size === 256) {
      assert.deepEqual(frame.subarray(0, 8), Buffer.from('89504e470d0a1a0a', 'hex'), 'ICO 256px PNG');
      assert.equal(frame.readUInt32BE(16), 256);
      assert.equal(frame.readUInt32BE(20), 256);
    } else {
      assert.equal(frame.readUInt32LE(0), 40, `ICO ${size}px BITMAPINFOHEADER`);
      assert.equal(frame.readInt32LE(4), size, `ICO ${size}px DIB width`);
      assert.equal(frame.readInt32LE(8), size * 2, `ICO ${size}px DIB XOR+AND height`);
      assert.equal(frame.readUInt16LE(12), 1, `ICO ${size}px DIB planes`);
      assert.equal(frame.readUInt16LE(14), 32, `ICO ${size}px DIB bpp`);
      assert.equal(frame.readUInt32LE(16), 0, `ICO ${size}px BI_RGB`);
    }
  }
  const ico32 = entries.find(e => e.width === 32)!;
  const dib32 = ico.subarray(ico32.imgOff, ico32.imgOff + ico32.bytes);
  const px32 = (x: number, y: number) => {
    const o = 40 + ((31 - y) * 32 + x) * 4;
    return [dib32[o + 2], dib32[o + 1], dib32[o]];
  };
  const [topR, , topB] = px32(16, 2);
  const [botR, , botB] = px32(16, 28);
  const [, promptG, promptB] = px32(13, 16);
  assert.ok(topR > 100 && topR > topB + 40, 'ICO 32px top border matches warm tunnel artwork');
  assert.ok(botR > 150 && botR > botB + 40, 'ICO 32px bottom border matches warm tunnel artwork');
  assert.ok(promptG > 180 && promptB > 180, 'ICO 32px center prompt matches cyan >_ artwork');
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

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import type { KeySessionDeps } from '#core';

const uiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourceDir = path.join(uiRoot, 'web');

test('the packaged page loads the exact shared dialog script as a file', () => {
  assert.ok(
    !fs.existsSync(path.join(sourceDir, 'key-session.js')),
    'standalone key-session.js must stay retired in favor of ui/src/components/key-session.ts',
  );
  const sourceHtml = fs.readFileSync(path.join(sourceDir, 'index.html'), 'utf8');
  assert.ok(!sourceHtml.includes('key-session.js'));

  const coreIife = fs.readFileSync(path.join(uiRoot, 'dist/sshboss-core.iife.js'), 'utf8');
  const page = fs.readFileSync(path.join(uiRoot, 'dist/index.html'), 'utf8');
  assert.ok(
    page.includes('<script src="/sshboss-core.iife.js"></script>'),
    'the packaged page must load the shared dialog bundle as a file',
  );
  assert.ok(!page.includes(coreIife), 'the packaged page must not inline the bundle');
  assert.ok(!page.includes('<script src="key-session.js"></script>'));
  assert.ok(coreIife.includes('createKeySessionController'));
});

test('controller instances keep import scan state private and expose only dialog actions', async () => {
  const { SSHBossKeySession } = await import('#core');
  const first = SSHBossKeySession.create({} as KeySessionDeps);
  const second = SSHBossKeySession.create({} as KeySessionDeps);
  assert.deepEqual(
    Object.keys(first).sort(),
    [
      'exportKeySession',
      'importKeySession',
      'keyImportFileChanged',
      'openKeySessionExport',
      'openKeySessionImport',
      'scanKeySessionBackup',
      'setKeyExportSelection',
      'setKeyImportSelection',
    ].sort(),
  );
  assert.notEqual(first.scanKeySessionBackup, second.scanKeySessionBackup);
  assert.ok(!('keyImportScanState' in first));

  const coreIife = fs.readFileSync(path.join(uiRoot, 'dist/sshboss-core.iife.js'), 'utf8');
  const dom = new JSDOM(`<!doctype html><script>${coreIife}</script>`, {
    runScripts: 'dangerously',
  });
  assert.equal(typeof dom.window.SSHBossCore?.SSHBossKeySession?.create, 'function');
  assert.equal(typeof dom.window.SSHBossCore?.terminalWindowLabel, 'function');
  assert.equal(typeof dom.window.SSHBossCore?.localRootSwitcher, 'function');
  dom.window.close();
});

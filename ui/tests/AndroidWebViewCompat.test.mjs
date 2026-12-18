import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const html = fs.readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');

test('handwritten inline scripts avoid syntax unsupported by Android API 26 WebView', () => {
  // The TypeScript bundles are lowered by esbuild to Chrome 69. Scripts kept
  // inline in index.html are not passed through esbuild, so guard the newer
  // operators that caused API 26's WebView parser to fail at startup.
  assert.doesNotMatch(html, /\?\./, 'optional chaining must be transpiled or written compatibly');
  assert.doesNotMatch(html, /\?\?/, 'nullish coalescing must be transpiled or written compatibly');
});

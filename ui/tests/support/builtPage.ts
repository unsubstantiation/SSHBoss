import fs from 'node:fs';
import path from 'node:path';

/**
 * The built page with its scripts spliced back in, for jsdom.
 *
 * `cargo xtask ui-build` ships dist/index.html loading boot, core, editor,
 * catalogs and app as separate files: the packaged CSP allows no inline
 * script, and jsdom does not fetch external scripts. Tests that boot the
 * real page replace each `<script src="...">` with the built file's
 * contents — in tag order, exactly as a browser would run them — so the
 * assertions keep exercising the shipped artifacts. A page without such
 * tags (the ui/web source template) passes through unchanged.
 */
export function builtPageHtml(distDir: string): string {
  const page = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
  return page.replace(/<script src="\/([^"]+)"><\/script>/g, (_tag, file: string) => {
    const code = fs.readFileSync(path.join(distDir, file), 'utf8');
    if (/<\/script/i.test(code)) {
      throw new Error(`built script ${file} contains a script terminator`);
    }
    return `<script>${code}</script>`;
  });
}

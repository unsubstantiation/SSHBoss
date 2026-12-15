/**
 * File mask matching shared by the page's pane filter and mask selection:
 * `*` and `?` globs, case-insensitive; a `|` separates include from exclude
 * tokens, comma/semicolon separate tokens, and a trailing `/` limits a token
 * to directories.
 */

export function globTokenToRegExp(pattern: string): RegExp {
  let expr = '^';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i] ?? '';
    if (ch === '*') expr += '.*';
    else if (ch === '?') expr += '.';
    else expr += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  expr += '$';
  return new RegExp(expr, 'i');
}

export function matchesWildcardMask(rawMask: unknown, entryName: string, isDir: boolean): boolean {
  const mask = String(rawMask || '').trim();
  if (!mask) return false;
  const parts = mask.split('|', 2);
  const incPart = parts[0] ?? '';
  const excPart = parts[1] ?? '';
  const parseTokens = (part: string): string[] =>
    part.split(/[;,]/).map(s => s.trim()).filter(Boolean);
  const includes = parseTokens(incPart);
  const excludes = parseTokens(excPart);
  const matchToken = (tok: string): boolean => {
    const dirOnly = tok.endsWith('/');
    if (dirOnly && !isDir) return false;
    const clean = dirOnly ? tok.slice(0, -1) : tok;
    if (!clean || clean === '*' || clean === '*.*') {
      return true;
    }
    return globTokenToRegExp(clean).test(entryName);
  };
  const included = includes.length === 0 ? true : includes.some(matchToken);
  if (!included) return false;
  if (excludes.some(matchToken)) return false;
  return true;
}

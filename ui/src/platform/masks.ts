/**
 * File-mask matching shared by the page's pane filter and mask selection.
 *
 * This is the name-only subset of the engine's `FileMask` contract:
 * case-sensitive `*` and `?` globs, comma/semicolon token lists, a `|` between
 * include/exclude groups, and a trailing `/` for directory-only tokens.
 * `FileMask` is authoritative. In particular `*.*` requires a dot, `?` matches
 * one Unicode code point, and a file include rule leaves directories
 * traversable. An empty mask accepts everything.
 *
 * Size/date criteria and path-qualified tokens need entry metadata or a
 * relative path and are deliberately transfer-only. This helper refuses such
 * masks instead of treating their punctuation as a literal wildcard, so a
 * pane selection cannot silently disagree with the eventual transfer.
 */

interface MaskToken {
  pattern: string;
  directoryOnly: boolean;
}

export function globTokenToRegExp(pattern: string): RegExp {
  let expr = '^';
  for (const ch of pattern) {
    if (ch === '*') expr += '[\\s\\S]*';
    else if (ch === '?') expr += '[\\s\\S]';
    else expr += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  // Absolute end-of-input; unlike `$`, this does not accept a final newline.
  expr += '(?![\\s\\S])';
  return new RegExp(expr, 'u');
}

function normalizeMask(rawMask: unknown): string {
  // Keep the authoritative FileMask trimming rule: spaces and quotes only.
  return String(rawMask || '').replace(/^[ "]+|[ "]+$/g, '');
}

function parseToken(raw: string): MaskToken | null {
  if (/[<>=]/.test(raw)) return null; // transfer-only size/date criteria
  const directoryOnly = raw.endsWith('/');
  const pattern = directoryOnly ? raw.slice(0, -1) : raw;
  if (pattern.includes('/')) return null; // transfer-only relative path
  return { pattern: pattern || '*', directoryOnly };
}

function parseTokens(part: string): MaskToken[] | null {
  const tokens: MaskToken[] = [];
  for (const raw of part.split(/[;,]/).map(token => token.trim()).filter(Boolean)) {
    const token = parseToken(raw);
    if (!token) return null;
    tokens.push(token);
  }
  return tokens;
}

export function matchesWildcardMask(rawMask: unknown, entryName: string, isDir: boolean): boolean {
  const mask = normalizeMask(rawMask);
  if (!mask) return true;
  const groups = mask.split('|');
  if (groups.length > 2) return false;
  const includes = parseTokens(groups[0] ?? '');
  const excludes = groups.length === 2 ? parseTokens(groups[1] ?? '') : [];
  if (!includes || !excludes) return false;

  const matches = (token: MaskToken, forExclude: boolean): boolean => {
    if (isDir) {
      if (!token.directoryOnly) {
        // FileMask keeps directories traversable under a file include rule,
        // while an exclude still applies to the directory name.
        return forExclude && globTokenToRegExp(token.pattern).test(entryName);
      }
      return globTokenToRegExp(token.pattern).test(entryName);
    }
    if (token.directoryOnly) return false;
    return globTokenToRegExp(token.pattern).test(entryName);
  };

  if (excludes.some(token => matches(token, true))) return false;
  if (includes.length === 0) return true;
  if (isDir && includes.some(token => !token.directoryOnly)) return true;
  return includes.some(token => matches(token, false));
}

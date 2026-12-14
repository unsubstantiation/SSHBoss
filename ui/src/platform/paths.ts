/**
 * Path handling for the page and its dialogs. Local paths use '/' or a Windows
 * drive; Android folder grants are content:// tree URIs whose document ids are
 * encoded by Android and must not be re-split on '/'.
 */

export function encodeSafSegment(name: unknown): string {
  return String(name === null || name === undefined ? '' : name)
    .replace(/%/g, '%25')
    .replace(/\?/g, '%3F')
    .replace(/#/g, '%23')
    .replace(/\//g, '%2F');
}

export function encodePath(value: unknown): string {
  /* encodeURIComponent throws a URIError on a lone surrogate, which is what
     a file name the file system holds in bytes that are not UTF-8 looks
     like after JSON.parse. One such name threw out of the click handler and
     left the whole page unusable; the server decodes these escapes with
     'surrogateescape' and gets the same name back. */
  const text = String(value === null || value === undefined ? '' : value);
  try {
    return encodeURIComponent(text);
  } catch (err) {
    let out = '';
    for (const ch of text) {
      const code = ch.codePointAt(0) ?? 0;
      if (code >= 0xDC80 && code <= 0xDCFF) {
        out += '%' + (code - 0xDC00).toString(16).toUpperCase().padStart(2, '0');
      } else {
        out += encodeURIComponent(ch);
      }
    }
    return out;
  }
}

export function joinPath(base: unknown, name: string): string {
  const rawBase = String(base || '');
  // Stripping the trailing slashes first and then adding one back is what
  // keeps the root from producing '//name': at '/', the stripped base is
  // empty and only the separator is added.
  const trimmed = rawBase.replace(/\/+$/, '');
  // Android documents are addressed as .../document/<id>. Joining them with
  // a plain '/' produced a URI the shell cannot open, which looked like a
  // broken folder deep inside a granted tree.
  if (isSafPath(trimmed)) {
    return trimmed + '/document/' + encodeSafSegment(name);
  }
  // Windows drive paths ('C:\', 'C:\Users') use their own separator without
  // leaving 'C:\/Users' at the drive root.
  if (/^[A-Za-z]:[\\/]/.test(rawBase)) {
    const winTrimmed = rawBase.replace(/[\\/]+$/, '');
    const sep = rawBase.indexOf('\\') >= 0 ? '\\' : '/';
    return winTrimmed + sep + name;
  }
  return trimmed + '/' + name;
}

export function parentPath(path: string): string {
  const trimmed = path.replace(/\/+$/, '');
  const index = trimmed.lastIndexOf('/');
  if (index <= 0) return '/';
  return trimmed.substring(0, index) || '/';
}

export function safParentPath(uri: string): string {
  const treeIndex = uri.indexOf('/tree/');
  if (treeIndex < 0) return uri;
  const authority = uri.substring(0, treeIndex);
  const afterTree = uri.substring(treeIndex + '/tree/'.length);
  const documentIndex = afterTree.indexOf('/document/');
  if (documentIndex < 0) return authority + '/tree/' + afterTree;
  const tree = afterTree.substring(0, documentIndex);
  const documents = afterTree.substring(documentIndex + '/document/'.length).split('/document/');
  documents.pop();
  return documents.length === 0
    ? authority + '/tree/' + tree
    : authority + '/tree/' + tree + '/document/' + documents.join('/document/');
}

export function safAtTreeRoot(uri: string): boolean {
  return safParentPath(uri) === uri.replace(/\/+$/, '');
}

export function isSafPath(path: unknown): boolean {
  return typeof path === 'string' && path.startsWith('content://');
}

export function localParentPath(path: string): string {
  if (isSafPath(path)) return safParentPath(path);
  if (typeof path === 'string' && /^[A-Za-z]:[\\/]/.test(path)) {
    const drive = path.substring(0, 2);
    const trimmed = path.replace(/[\\/]+$/, '');
    if (trimmed.length <= 2) return drive + '\\';
    const sep = Math.max(trimmed.lastIndexOf('\\'), trimmed.lastIndexOf('/'));
    if (sep <= 2) return drive + '\\';
    return trimmed.substring(0, sep);
  }
  return parentPath(path);
}

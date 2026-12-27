/**
 * Plain-text clipboard copy shared by the page's pane and log context menus,
 * plus the injected clipboard seam the controllers copy through.
 *
 * Tries the native OS clipboard first, then the WebView clipboard API, then a
 * temporary textarea with `document.execCommand('copy')`. Lookups happen on
 * every call so tests and hosts that replace `navigator.clipboard` or
 * `document.execCommand` after load are honoured.
 */

import { writeNativeClipboardText } from '../transport/index.js';
import type { ClipboardWriterLike } from './host-deps.js';

export interface ClipboardCopyOptions {
  /**
   * Fall back to a temporary textarea with `document.execCommand('copy')`
   * when neither clipboard API succeeded. Background sync (the X2Go viewer's
   * remote selection) turns this off so it cannot move focus.
   */
  textareaFallback?: boolean;
}

export async function copyTextToClipboard(
  text: string,
  host?: unknown,
  options: ClipboardCopyOptions = {},
): Promise<boolean> {
  if (!text) return false;
  const win = (host ?? (typeof window !== 'undefined' ? window : undefined)) as
    (Window & typeof globalThis) | undefined;
  const doc = win?.document ?? (typeof document !== 'undefined' ? document : null);
  let copied = false;
  try {
    copied = (await writeNativeClipboardText(text, win)) === true;
  } catch (_) { /* fall back to WebView clipboard */ }
  try {
    const clipboard = win?.navigator?.clipboard;
    if (clipboard && clipboard.writeText) {
      await clipboard.writeText(text);
      copied = true;
    }
  } catch (_) { /* fall back to textarea copy */ }
  if (!copied && doc && options.textareaFallback !== false) {
    const field = doc.createElement('textarea');
    field.value = text;
    field.style.cssText = 'position:fixed;left:-9999px;top:0';
    doc.body.appendChild(field);
    field.focus();
    field.select();
    try {
      copied = doc.execCommand('copy');
    } catch (_) {
      copied = false;
    }
    field.remove();
  }
  return copied;
}

/**
 * Copies through the shared core global (`SSHBossCore.copyTextToClipboard`), so
 * every app runs the same native-first copy chain. Answers `false` when the page
 * has not installed the core.
 */
export async function copyTextThroughCore(
  text: string,
  host: unknown = typeof window !== 'undefined' ? window : undefined,
  options?: ClipboardCopyOptions,
): Promise<boolean> {
  const core = (host as { SSHBossCore?: { copyTextToClipboard?: typeof copyTextToClipboard } } | null | undefined)?.SSHBossCore;
  return core?.copyTextToClipboard ? core.copyTextToClipboard(text, host, options) : false;
}

/**
 * Writes through a controller's injected clipboard writer (the test seam every
 * controller receives via `hostClipboard`), answering whether the text reached
 * the clipboard. A missing writer or a rejected write answers `false` instead
 * of throwing, so the caller only decides what to toast.
 */
export async function writeClipboardText(
  clip: ClipboardWriterLike | null | undefined,
  text: string,
): Promise<boolean> {
  if (!clip || typeof clip.writeText !== 'function') return false;
  try {
    await clip.writeText(text);
    return true;
  } catch {
    return false;
  }
}

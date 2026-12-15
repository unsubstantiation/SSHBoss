/**
 * Remembered terminal font size helpers shared by the page and the terminal
 * window. The size is clamped to the readable range, persisted under the
 * shared storage key, and remembered in memory when storage is unavailable.
 */

import {
  DEFAULT_TERMINAL_FONT_SIZE,
  TERMINAL_FONT_SIZE_STORAGE_KEY,
  clampTerminalFontSize,
} from './terminal.js';

export interface TerminalFontStore {
  remembered: number | null;
}

export interface TerminalFontStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function createTerminalFontStore(): TerminalFontStore {
  return { remembered: null };
}

export function readTerminalFontSize(
  store: TerminalFontStore,
  storage?: TerminalFontStorageLike | null,
  fallback: number = DEFAULT_TERMINAL_FONT_SIZE,
): number {
  try {
    const raw = storage ? storage.getItem(TERMINAL_FONT_SIZE_STORAGE_KEY) : null;
    if (raw !== null && raw !== '') {
      const parsed = Number(raw);
      if (Number.isFinite(parsed)) {
        const clamped = clampTerminalFontSize(parsed);
        store.remembered = clamped;
        return clamped;
      }
    }
  } catch (_) { /* Storage can be unavailable or disabled. */ }
  return store.remembered !== null
    ? store.remembered
    : clampTerminalFontSize(fallback);
}

export function saveTerminalFontSize(
  store: TerminalFontStore,
  size: number,
  storage?: TerminalFontStorageLike | null,
): number | null {
  if (!Number.isFinite(size)) return null;
  const clamped = clampTerminalFontSize(size);
  store.remembered = clamped;
  try {
    if (storage) storage.setItem(TERMINAL_FONT_SIZE_STORAGE_KEY, String(clamped));
  } catch (_) { /* Storage can be unavailable or disabled. */ }
  return clamped;
}

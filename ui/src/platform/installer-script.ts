/**
 * Installer script editing helpers shared by the page's Mosh dialog, the
 * Remote Desktop controller and the Preferences controller: newline
 * normalization, UTF-8 base64 command encoding, script editor text access,
 * toolbar state, saving and script copying.
 */

import { copyTextToClipboard } from './clipboard.js';

/** Normalizes installer script text to LF line endings. */
export function normalizeScriptText(raw: unknown): string {
  return String(raw || '').replace(/\r\n?/g, '\n');
}

/** Encodes script text as base64 of its UTF-8 bytes after newline normalization. */
export function utf8ToBase64(text: string): string {
  const normalized = normalizeScriptText(text);
  if (typeof TextEncoder !== 'undefined') {
    const bytes = new TextEncoder().encode(normalized);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i] ?? 0);
    return btoa(binary);
  }
  return btoa(unescape(encodeURIComponent(normalized)));
}

/**
 * The shell command that decodes a base64 script and runs it with bash.
 * Callers may pass their own encoder (tests and hosts override the page's
 * encoding hook) while the default encodes UTF-8 after newline normalization.
 */
export function base64ShellCommand(
  script: string,
  encode: (text: string) => string = utf8ToBase64,
): string {
  return "printf %s '" + encode(script) + "' | base64 -d | bash";
}

export interface ScriptEditorElementLike {
  textContent: string | null;
  value?: string;
}

/** Reads and normalizes the value of a script editor element. */
export function readScriptEditorValue(element: ScriptEditorElementLike | null | undefined): string {
  if (!element) return '';
  const value = typeof element.value === 'string' ? element.value : (element.textContent || '');
  return normalizeScriptText(value);
}

/** Writes normalized text into the textarea value and text content. */
export function writeScriptEditorValue(
  element: ScriptEditorElementLike | null | undefined,
  text: string,
): void {
  if (!element) return;
  const normalized = normalizeScriptText(text);
  element.textContent = normalized;
  element.value = normalized;
}

export interface InstallerScriptToolbarMeta {
  savedScript?: string | null;
  defaultScript?: string | null;
  isCustom?: boolean;
  combined?: boolean;
}

export interface InstallerScriptToolbarState {
  /** Already translated status line; empty when the editor is blank. */
  message: string;
  saveDisabled: boolean;
  resetDisabled: boolean;
}

/**
 * Computes the shared installer script toolbar state: the status line, the
 * Save custom script button and the Reset to default button.
 */
export function installerScriptToolbarState(
  current: string,
  meta: InstallerScriptToolbarMeta,
  t: (key: string, params?: Record<string, unknown>) => string,
): InstallerScriptToolbarState {
  const saved = normalizeScriptText(meta.savedScript || '');
  const def = normalizeScriptText(meta.defaultScript || saved);
  const isCustom = !!meta.isCustom;
  const modified = !!current && current !== saved;
  let message = '';
  if (current.trim()) {
    if (meta.combined) {
      message = t('Combined X2Go + XFCE preview (untick XFCE or use Preferences to save separately)');
    } else if (modified) {
      message = t('Edited (unsaved)');
    } else if (isCustom) {
      message = t('Custom saved script');
    } else {
      message = t('Default script');
    }
  }
  return {
    message,
    saveDisabled: !!meta.combined || !current.trim() || (!modified && !isCustom),
    resetDisabled: !def || (current === def && !isCustom),
  };
}

/**
 * Applies a computed toolbar state to its three elements: the status line,
 * the Save button (`saveDisabled`) and the Reset button (`resetDisabled`).
 * `byId` is the caller's element lookup; `ids` names the three elements.
 */
export function applyInstallerScriptToolbar(
  toolbar: InstallerScriptToolbarState,
  byId: (id: string) => { textContent: string | null; disabled: boolean } | null | undefined,
  ids: { state: string; save: string; reset: string },
): void {
  const stateEl = byId(ids.state);
  if (stateEl) stateEl.textContent = toolbar.message;
  const saveBtn = byId(ids.save);
  if (saveBtn) saveBtn.disabled = toolbar.saveDisabled;
  const resetBtn = byId(ids.reset);
  if (resetBtn) resetBtn.disabled = toolbar.resetDisabled;
}

export interface InstallerScriptSaveReply {
  success?: boolean;
  error?: unknown;
  install_script?: string;
  is_custom?: boolean;
}

export interface InstallerScriptSaveDeps {
  t(key: string, params?: Record<string, unknown>): string;
  errorMessage(error: unknown, fallback: string): string;
  toast(message: string, isError?: boolean): void;
}

/**
 * Runs the common validation and request/error handling for custom installer
 * script saves. State updates remain with each dialog because the Mosh and
 * Remote Desktop response shapes are intentionally different.
 */
export async function requestInstallerScriptSave<Reply extends InstallerScriptSaveReply>(
  script: string,
  request: () => Promise<Reply>,
  deps: InstallerScriptSaveDeps,
): Promise<{ data: Reply; script: string } | null> {
  const { t, errorMessage, toast } = deps;
  if (!script.trim() || script.includes('\0')) {
    toast(t('Installer script must not be empty.'), true);
    return null;
  }
  try {
    const data = await request();
    if (!data || !data.success) {
      toast(errorMessage(data?.error, t('Cannot store the custom installer script.')), true);
      return null;
    }
    return { data, script: normalizeScriptText(data.install_script || script) };
  } catch (error) {
    toast(t('Cannot reach the SSHBoss backend: {error}', { error: String(error) }), true);
    return null;
  }
}

export interface ScriptCopyDeps {
  doc?: Document | null;
  toast(message: string, isError?: boolean): void;
  t(key: string): string;
}

/**
 * Copies script editor text to the clipboard: the native OS clipboard when
 * available, then the WebView clipboard API, then a temporary textarea. The
 * user gets a notice or an error depending on whether the text reached the
 * clipboard.
 */
export async function copyScriptToClipboard(text: string, deps: ScriptCopyDeps): Promise<void> {
  const { toast, t } = deps;
  if (!text) {
    toast(t('No script to copy.'), true);
    return;
  }
  const host = deps.doc?.defaultView ?? undefined;
  const copied = await copyTextToClipboard(text, host);
  toast(
    copied ? t('Script copied to clipboard.') : t('Copy failed — select the script manually.'),
    !copied,
  );
}

/**
 * Host-environment seams for the dialog controllers.
 *
 * Every controller factory receives optional stubs for the browser globals it
 * needs - a document, a window, `confirm`, `prompt`, a clipboard writer - so
 * the node test suites can drive it without a WebView. Each factory used to
 * spell its own "stub else global" fallback, and the copies had already
 * drifted (some guarded `typeof`, some captured the document eagerly at
 * factory time, one spelled the confirm seam `confirmFn`). The fallbacks live
 * here once; the injected fields stay in each controller's dependency bag so
 * existing test seams keep working.
 */

/** A `window.confirm`-shaped decision prompt. */
export type ConfirmDialog = (message: string) => boolean;

/** A `window.prompt`-shaped question. */
export type PromptDialog = (message: string, defaultValue?: string) => string | null;

/** The one clipboard method the controllers need. */
export interface ClipboardWriterLike {
  writeText(text: string): Promise<void>;
}

/**
 * The document to use: the injected stub, else the global. Factories that run
 * where a document may be absent should call {@link optionalHostDocument}.
 */
export function hostDocument(doc?: Document | null): Document {
  return doc ?? document;
}

/**
 * Like {@link hostDocument}, but a document-less host (bare node) gets
 * `undefined` instead of a `ReferenceError`.
 */
export function optionalHostDocument(doc?: Document | null): Document | undefined {
  return doc ?? (typeof document !== 'undefined' ? document : undefined);
}

/** The window to use: the injected stub, else the global. */
export function hostWindow<W = Window & typeof globalThis>(injected?: W | null): W {
  return (injected ?? (typeof window !== 'undefined' ? window : undefined)) as W;
}

/**
 * The document and dialog host bindings a controller factory starts from,
 * resolved once. Destructure only the members the controller uses.
 */
export function controllerEnv(deps: {
  doc?: Document | null;
  promptDialog?: PromptDialog | null;
  confirmDialog?: ConfirmDialog | null;
}): { doc: Document; promptUser: PromptDialog; confirmUser: ConfirmDialog } {
  return {
    doc: hostDocument(deps.doc),
    promptUser: hostPrompt(deps.promptDialog),
    confirmUser: hostConfirm(deps.confirmDialog),
  };
}

/**
 * Binds the error-toast idiom shared by every controller:
 * `toast(errorMessage(detail, fallback), true)` logged as an error entry.
 */
export function makeToastError(
  toast: (message: string, isError?: boolean) => void,
  errorMessage: (err: unknown, fallback: string) => string,
): (detail: unknown, fallback: string) => void {
  return (detail, fallback) => {
    toast(errorMessage(detail, fallback), true);
  };
}

/**
 * The confirm prompt to use: the injected stub, else the global `confirm`
 * (answered `false` where no such global exists).
 */
export function hostConfirm(injected?: ConfirmDialog | null): ConfirmDialog {
  return injected ?? ((message: string): boolean =>
    typeof globalThis.confirm === 'function' ? globalThis.confirm(message) : false);
}

/**
 * The prompt to use: the injected stub, else the global `prompt` (`null`
 * where no such global exists).
 */
export function hostPrompt(injected?: PromptDialog | null): PromptDialog {
  return injected
    ?? ((message: string, defaultValue?: string): string | null => {
      if (typeof globalThis.prompt !== 'function') return null;
      return defaultValue !== undefined
        ? globalThis.prompt(message, defaultValue)
        : globalThis.prompt(message);
    });
}

/**
 * The clipboard writer to use. An injected `null` is honoured as "this host
 * has no clipboard" (tests drive the failure path with it); only `undefined`
 * falls back to the global `navigator.clipboard`, else `null`.
 */
export function hostClipboard(injected?: ClipboardWriterLike | null): ClipboardWriterLike | null {
  if (injected !== undefined) return injected;
  return typeof navigator !== 'undefined' && navigator.clipboard ? navigator.clipboard : null;
}

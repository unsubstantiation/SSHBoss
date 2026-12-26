import { TransportError, type TranslateFn, type TransportClient } from './client.js';
import {
  readTauriWindowLabel,
  TauriTransport,
  type TauriInternalsLike,
  type TauriWindowMetadata,
} from './tauri.js';

export { readTauriWindowLabel, TransportError, TauriTransport };
export type { TransportClient, TauriInternalsLike, TauriWindowMetadata };

interface HostGlobal {
  __TAURI_INTERNALS__?: TauriInternalsLike;
}

export interface CreateTransportOptions {
  host?: unknown;
  translate?: TranslateFn;
}

/** The one transport this application has is the native shell's in-process IPC. */
export function createTransport(options: CreateTransportOptions = {}): TransportClient | null {
  const host = (options.host ?? globalThis) as HostGlobal;
  return host && typeof host.__TAURI_INTERNALS__?.invoke === 'function'
    ? new TauriTransport(host.__TAURI_INTERNALS__, options.translate)
    : null;
}

/**
 * The native command bridge, or `null` outside the Tauri shell.
 *
 * Platform modules need to call shell commands that are not part of the
 * `CommanderService` envelope (the Android folder picker, the share hand-off
 * and the foreground service). They must not reach for the global themselves:
 * `cargo xtask check-repo-hygiene` keeps the transport boundary in this directory,
 * so this is the one door.
 */
export function nativeInvoker(
  host: unknown = globalThis,
): TauriInternalsLike | null {
  const candidate = host as HostGlobal | null | undefined;
  return candidate && typeof candidate.__TAURI_INTERNALS__?.invoke === 'function'
    ? candidate.__TAURI_INTERNALS__
    : null;
}

/**
 * Reads UTF-8 text from the native OS clipboard via Tauri IPC when available,
 * returning `null` outside the native shell or when the host command fails so
 * callers can fall back to standard WebView clipboard APIs.
 */
export async function readNativeClipboardText(
  host: unknown = globalThis,
): Promise<string | null> {
  const invoker = nativeInvoker(host);
  if (!invoker) {
    return null;
  }
  try {
    const reply = await invoker.invoke<{ success?: boolean; text?: unknown }>(
      'sshboss_read_clipboard',
      {},
    );
    if (reply && reply.success === true && typeof reply.text === 'string') {
      return reply.text;
    }
  } catch {
    // Fall back to standard WebView / browser clipboard APIs.
  }
  return null;
}

/**
 * Writes UTF-8 text to the native OS clipboard via Tauri IPC when available.
 */
export async function writeNativeClipboardText(
  text: string,
  host: unknown = globalThis,
): Promise<boolean> {
  const invoker = nativeInvoker(host);
  if (!invoker) {
    return false;
  }
  try {
    const reply = await invoker.invoke<{ success?: boolean }>(
      'sshboss_write_clipboard',
      { text },
    );
    return Boolean(reply && reply.success === true);
  } catch {
    return false;
  }
}

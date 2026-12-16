import type { HostCapabilities } from './capabilities.js';
import { listenNativeFileDrop } from './native.js';

export type NativeDropEventHandler = (payload: unknown) => void | Promise<void>;
export type NativeDropRegistrar = (
  handler: (event: unknown) => void,
) => Promise<(() => void) | void> | (() => void) | void;

export interface NativeDropSubscriptionOptions {
  /** Injectable so listener setup, failure and teardown can be tested off-host. */
  listen?: NativeDropRegistrar;
  /** Defaults to the page window when available. Pass null to disable unload cleanup. */
  lifecycle?: EventTarget | null;
}

function eventPayload(event: unknown): unknown {
  if (event && typeof event === 'object' && 'payload' in event) {
    return (event as { payload?: unknown }).payload;
  }
  return event;
}

function safelyUnlisten(unlisten: (() => void) | void): void {
  if (typeof unlisten !== 'function') return;
  try {
    unlisten();
  } catch {
    // A failing shell cleanup must not interrupt page teardown.
  }
}

/**
 * Subscribe the shared page controller to operating-system file drops only
 * when the native host explicitly advertises that integration. This owns the
 * native event-envelope handling and unload lifecycle; the page callback
 * continues to decide which pane receives a drop and how the result is shown.
 */
export function subscribeNativeFileDrops(
  capabilities: Pick<HostCapabilities, 'nativeFileDrop'> | null | undefined,
  onDrop: NativeDropEventHandler,
  options: NativeDropSubscriptionOptions = {},
): () => void {
  if (capabilities?.nativeFileDrop !== true) return () => {};

  const listen = options.listen ?? listenNativeFileDrop;
  const lifecycle = options.lifecycle === undefined
    ? (typeof window === 'undefined' ? null : window)
    : options.lifecycle;
  let active = true;
  let unlisten: (() => void) | undefined;
  const onBeforeUnload: EventListener = () => dispose();

  function dispose(): void {
    if (!active) return;
    active = false;
    lifecycle?.removeEventListener('beforeunload', onBeforeUnload);
    const cleanup = unlisten;
    unlisten = undefined;
    safelyUnlisten(cleanup);
  }

  const deliver = (event: unknown): void => {
    if (!active) return;
    void Promise.resolve()
      .then(() => onDrop(eventPayload(event)))
      .catch(() => { /* One rejected drop must not stop later native events. */ });
  };

  lifecycle?.addEventListener('beforeunload', onBeforeUnload);
  void Promise.resolve()
    .then(() => listen(deliver))
    .then(cleanup => {
      if (typeof cleanup !== 'function') return;
      if (!active) safelyUnlisten(cleanup);
      else unlisten = cleanup;
    })
    .catch(() => { /* A missing event plugin leaves OS drops unavailable. */ });

  return dispose;
}

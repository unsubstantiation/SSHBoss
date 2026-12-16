import type { TransportClient } from '../transport/client.js';
import { TransportError } from '../transport/client.js';
import { nativeInvoker, type TauriInternalsLike } from '../transport/index.js';
import type { LocalRootEntry } from '../types/api.js';

/**
 * The Android Storage Access Framework folder picker.
 *
 * The WebView cannot open Android's document picker by itself: a `content://`
 * tree URI is only obtainable from platform code. The native shell therefore
 * exposes two `invoke` commands (`sshboss_pick_saf_tree` to open the picker and
 * `sshboss_request_saf_tree` to register a tree the caller already holds), and
 * this module is the one place that calls them.
 *
 * The same bundle runs in the browser and on the desktop, where there is no
 * SAF. There the picker resolves to `null` and the caller hides the control,
 * instead of every call site probing for `__TAURI_INTERNALS__` itself.
 */

/**
 * The `invoke` shape the shell exposes. It is the transport's own type, so a
 * command bridge and an API transport can never drift apart.
 */
export type NativeInvoker = TauriInternalsLike;

export type SafRootEntry = Omit<LocalRootEntry, 'kind'> & { kind: 'saf_tree' };

interface SafTreeReply {
  success?: boolean;
  root?: SafRootEntry;
  error?: string;
  cancelled?: boolean;
}

export { nativeInvoker };

export interface BiometricStatus {
  available: boolean;
  enabled: boolean;
}

function requiredNativeInvoker(invoker?: NativeInvoker | null): NativeInvoker {
  const candidate = invoker === undefined ? nativeInvoker() : invoker;
  if (!candidate) throw new Error('The native SSHBoss bridge is not available.');
  return candidate;
}

export interface NativeInvokerOption {
  invoker?: NativeInvoker | null;
}

function resolveNativeInvoker(options: NativeInvokerOption): NativeInvoker | null {
  return options.invoker === undefined ? nativeInvoker() : options.invoker;
}

/** Native Android commands kept behind the shared page bridge. */
export async function readBiometricStatus(options: NativeInvokerOption = {}): Promise<BiometricStatus> {
  return requiredNativeInvoker(options.invoker).invoke<BiometricStatus>('sshboss_biometric_status');
}

export async function unlockWithBiometrics(options: NativeInvokerOption = {}): Promise<{ success?: boolean }> {
  return requiredNativeInvoker(options.invoker).invoke<{ success?: boolean }>('sshboss_biometric_unlock');
}

export async function disableBiometrics(options: NativeInvokerOption = {}): Promise<unknown> {
  return requiredNativeInvoker(options.invoker).invoke('sshboss_biometric_disable');
}

export async function enrollBiometrics(password: string, options: NativeInvokerOption = {}): Promise<unknown> {
  return requiredNativeInvoker(options.invoker).invoke('sshboss_biometric_enroll', { password });
}

/** Subscribe to the desktop shell's operating-system file-drop event. */
export async function listenNativeFileDrop(
  handler: (event: unknown) => void,
  options: NativeInvokerOption = {},
): Promise<() => void> {
  const invoker = resolveNativeInvoker(options);
  if (!invoker?.transformCallback) return () => {};
  const eventName = 'native:file-drop';
  const callback = invoker.transformCallback(handler);
  const eventId = await invoker.invoke<number>('plugin:event|listen', {
    event: eventName,
    target: { kind: 'Any' },
    handler: callback,
  });
  if (!Number.isSafeInteger(eventId)) return () => {};
  return () => {
    void Promise.resolve()
      .then(() => invoker.invoke('plugin:event|unlisten', { event: eventName, eventId }))
      .catch(() => {});
  };
}

/** Opens a validated web URL in a browser. */
export async function openExternalUri(
  uri: string,
  options: NativeInvokerOption = {},
): Promise<boolean> {
  const invoker = resolveNativeInvoker(options);
  if (!invoker) return false;
  try {
    if (/[\s\u0000-\u001f\u007f\\]/.test(uri)) return false;
    // `URL` treats `https:///host` as a host, while the native contract
    // requires an authority immediately after the scheme separator.
    if (!/^https?:\/\/[^/?#]+/i.test(uri)) return false;
    const parsed = new URL(uri);
    if (!['http:', 'https:'].includes(parsed.protocol) ||
        !parsed.hostname || parsed.port === '0' || parsed.username || parsed.password) return false;
    const reply = await invoker.invoke<{ opened?: boolean }>('sshboss_open_external_uri', { uri });
    return reply?.opened === true;
  } catch {
    return false;
  }
}

/**
 * Opens the Android folder picker and registers the granted tree as a local
 * root. Resolves to `null` when the shell has no SAF bridge, when the user
 * cancelled, or when the native side refused the URI.
 *
 * `registerTree` is used when the URI is already known (a share intent, a saved
 * root, or the shell's own `sshboss_pick_saf_tree` that only returns a URI).
 */
export async function requestSafTree(options: NativeInvokerOption & {
  registerTree?: (uri: string) => Promise<SafRootEntry | null>;
} = {}): Promise<LocalRootEntry | null> {
  const register = options.registerTree ?? (async (uri: string) => {
    const invoker = resolveNativeInvoker(options);
    if (!invoker) {
      return null;
    }
    const reply = await invoker.invoke<SafTreeReply>('sshboss_request_saf_tree', { uri });
    if (!reply || reply.success === false || !reply.root) {
      return null;
    }
    return reply.root;
  });

  const invoker = resolveNativeInvoker(options);
  if (!invoker && !options.registerTree) {
    return null;
  }

  let uri: string | null = null;
  if (invoker) {
    const picked = await invoker
      .invoke<{ uri?: string; cancelled?: boolean }>('sshboss_pick_saf_tree')
      .catch(() => null);
    if (picked && typeof picked.uri === 'string' && picked.uri.startsWith('content://')) {
      uri = picked.uri;
    }
  }
  if (!uri) {
    return null;
  }
  return register(uri);
}

/**
 * Fetches the local roots and turns each `content://` entry into a SAF root,
 * so a picker-selected folder survives a restart even though Android's
 * persisted permission is held by the shell rather than by the page.
 */
export async function listSafRoots(transport: TransportClient): Promise<LocalRootEntry[]> {
  try {
    const reply = await transport.get<{ roots: LocalRootEntry[] }>('/api/local/roots');
    return (reply?.roots ?? []).filter((root) => root.path.startsWith('content://'));
  } catch (error) {
    if (error instanceof TransportError && error.status >= 400) {
      return [];
    }
    return [];
  }
}

/**
 * Delivers files another Android application shared with SSHBoss.
 *
 * The shell stages each URI into app-private storage and records the same
 * pending-upload manifest that the desktop `--shell-upload` hand-off uses, so
 * the page offers one confirmation flow on both apps.
 */
export async function handleShareIntent(
  uris: string[],
  options: NativeInvokerOption = {},
): Promise<{ staged: string[]; manifest: Record<string, unknown> } | null> {
  const invoker = resolveNativeInvoker(options);
  if (!invoker || uris.length === 0) {
    return null;
  }
  const reply = await invoker
    .invoke<{ success?: boolean; staged?: string[]; manifest?: Record<string, unknown> }>(
      'sshboss_handle_share_intent',
      { uris },
    )
    .catch(() => null);
  if (!reply || reply.success === false || !reply.manifest) {
    return null;
  }
  return { staged: reply.staged ?? [], manifest: reply.manifest };
}

/** Opens Android's chooser after the native host stages the selected files. */
export async function shareFiles(
  source: { side: 'local' | 'remote'; tab: number | null; directory: string; names: string[] },
  options: NativeInvokerOption = {},
): Promise<void> {
  const invoker = resolveNativeInvoker(options);
  if (!invoker) throw new Error('Android sharing is not available.');
  await invoker.invoke('sshboss_share_files', source);
}

/** Starts or stops the Android foreground service that keeps transfers alive. */
export class ForegroundTransferBridge {
  private readonly invoker: NativeInvoker | null;
  private running = false;
  private lastProgress = -1;

  public constructor(invoker: NativeInvoker | null = nativeInvoker()) {
    this.invoker = invoker;
  }

  public get available(): boolean {
    return this.invoker !== null;
  }

  public get isRunning(): boolean {
    return this.running;
  }

  public async start(title: string, ongoing = 1): Promise<boolean> {
    if (!this.invoker) {
      return false;
    }
    const safeTitle = String(title ?? '');
    const safeOngoing = typeof ongoing === 'number' && Number.isFinite(ongoing)
      ? Math.max(0, Math.floor(ongoing))
      : 1;
    try {
      await this.invoker.invoke('sshboss_foreground_start', { title: safeTitle, ongoing: safeOngoing });
      this.running = true;
      this.lastProgress = -1;
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Reports byte progress. Android rate-limits notification updates, and the
   * queue polls twice a second, so identical percentages are dropped here.
   */
  public async update(done: number, total: number): Promise<boolean> {
    if (!this.invoker || !this.running) {
      return false;
    }
    const percent = total > 0 ? Math.floor((done * 100) / total) : 0;
    if (percent === this.lastProgress && percent !== 100) {
      return true;
    }
    this.lastProgress = percent;
    try {
      await this.invoker.invoke('sshboss_foreground_update', { done, total });
      return true;
    } catch {
      return false;
    }
  }

  public async stop(): Promise<boolean> {
    if (!this.invoker) {
      return false;
    }
    try {
      await this.invoker.invoke('sshboss_foreground_stop');
      return true;
    } catch {
      return false;
    } finally {
      this.running = false;
      this.lastProgress = -1;
    }
  }
}

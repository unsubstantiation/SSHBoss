import type {
  ApiEnvelope,
  ApiReply,
  HostKeyChallenge,
  TransportEventMap,
} from '../types/api.js';
import { TransportError, type TranslateFn, type TransportClient } from './client.js';

export interface TauriWindowMetadata {
  currentWindow?: {
    label?: unknown;
  };
}

export interface TauriInternalsLike {
  invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  /** Tauri's callback bridge used by the event plugin to deliver native events. */
  transformCallback?(callback: (payload: unknown) => void, once?: boolean): number;
  metadata?: TauriWindowMetadata;
}

/**
 * Read the current Tauri window label from `__TAURI_INTERNALS__.metadata`, or
 * return `null` when unavailable. Kept inside `ui/src/transport/` so the
 * shell-internals boundary remains enforced in one place.
 */
export function readTauriWindowLabel(host: unknown = globalThis): string | null {
  try {
    const candidate = host as { __TAURI_INTERNALS__?: TauriInternalsLike } | null | undefined;
    const label = candidate?.__TAURI_INTERNALS__?.metadata?.currentWindow?.label;
    return typeof label === 'string' && label ? label : null;
  } catch {
    return null;
  }
}

interface ErrorPayload {
  error?: string;
  challenge?: HostKeyChallenge;
}

export class TauriTransport implements TransportClient {
  public readonly mode = 'tauri' as const;
  private readonly internals: TauriInternalsLike;
  private t: TranslateFn = (key, params) => key.replace(/\{([a-z]+)\}/g,
    (match, name: string) => params?.[name] === undefined ? match : String(params[name]));
  private readonly listeners = new Map<
    keyof TransportEventMap,
    Set<(payload: never) => void>
  >();

  public constructor(internals: TauriInternalsLike, translate?: TranslateFn) {
    this.internals = internals;
    if (translate) this.t = translate;
  }

  /** Binds the page catalog translator; until then messages stay in English. */
  public setTranslator(translate: TranslateFn): void {
    this.t = translate;
  }

  public async request<T = unknown>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<T> {
    const envelope: ApiEnvelope = {
      method: method.toUpperCase(),
      path,
      body: body ?? {},
    };
    const reply = await this.internals.invoke<ApiReply<T & ErrorPayload>>(
      'sshboss_invoke',
      { envelope },
    );
    if (reply.status >= 400) {
      const errBody = (reply.payload ?? {}) as ErrorPayload;
      throw new TransportError(
        errBody.error ?? this.t('IPC error ({status})', {status: reply.status}),
        reply.status,
        { hostKeyChallenge: errBody.challenge, payload: errBody as Record<string, unknown> },
      );
    }
    return reply.payload;
  }

  public get<T = unknown>(path: string): Promise<T> {
    return this.request<T>('GET', path);
  }

  public post<T = unknown>(path: string, body: unknown = {}): Promise<T> {
    return this.request<T>('POST', path, body);
  }

  public subscribe<K extends keyof TransportEventMap>(
    event: K,
    handler: (payload: TransportEventMap[K]) => void,
  ): () => void {
    let bucket = this.listeners.get(event);
    if (!bucket) {
      bucket = new Set();
      this.listeners.set(event, bucket);
    }
    const wrapped = handler as unknown as (payload: never) => void;
    bucket.add(wrapped);
    return () => {
      bucket?.delete(wrapped);
    };
  }

  public dispatchNativeEvent<K extends keyof TransportEventMap>(
    event: K,
    payload: TransportEventMap[K],
  ): void {
    const bucket = this.listeners.get(event);
    if (!bucket) {
      return;
    }
    for (const listener of bucket) {
      (listener as unknown as (data: TransportEventMap[K]) => void)(payload);
    }
  }
}

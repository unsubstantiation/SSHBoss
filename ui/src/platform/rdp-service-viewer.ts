import { RdpViewerSession, type RdpDesktopFrame, type RdpViewerOptions, type RdpViewerTransport } from './rdp-viewer-session.js';
import type { DesktopInputEvent } from './desktop-input.js';
import { decodeBoundedBase64 } from './files.js';
import { DESKTOP_MAX_DIMENSION, DESKTOP_MAX_PIXELS } from './frame-limits.js';

/** IPC calls must reject on transport errors; service errors are checked here. */
export interface RdpServiceApi {
  get(path: string): Promise<unknown>;
  post(path: string, body: Record<string, unknown>): Promise<unknown>;
}
export interface RdpOpenOptions {
  tab: number;
  host: string;
  port?: number;
  username: string;
  password: string;
  domain?: string;
  width: number;
  height: number;
  via_ssh?: boolean;
  tls_only?: boolean;
  ca_pem?: string;
  color_depth?: number;
  compression?: boolean;
  fullscreen?: boolean;
  save_password?: boolean;
}
const CHUNK_BYTES = 512 * 1024;

/** What the open reply says about storing the typed password for the site. */
export interface RdpOpenResult {
  passwordSaved: boolean;
  passwordSaveError: string | null;
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid RDP service response.');
  return value as Record<string, unknown>;
}
function reply(value: unknown): Record<string, unknown> {
  const obj = record(value);
  if (obj.success !== true) throw new Error(typeof obj.error === 'string' ? obj.error : 'RDP service request failed.');
  return obj;
}
function integer(value: unknown, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) throw new Error('Invalid RDP frame metadata.');
  return value;
}
const invalidRdpChunk = () => new Error('Invalid RDP frame chunk.');

/**
 * In-app RDP service adapter. One poll is in flight at a time and only
 * complete, validated frames reach the surface. Closing during open still
 * closes a late session.
 */
export class RdpServiceViewer implements RdpViewerTransport {
  private readonly viewer: RdpViewerSession;
  private generation: string | null = null;
  private closed = false;
  private unicodeInput = false;
  private requestId: string | null = null;
  private cancelTimer: ReturnType<typeof setTimeout> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private pending: { sequence: number; width: number; height: number; pixels: Uint8Array; offset: number } | null = null;

  constructor(container: HTMLElement, private readonly api: RdpServiceApi, private readonly tab: number,
              private readonly onError?: (error: Error) => void,
              private readonly onFrame?: () => void,
              viewerOptions?: RdpViewerOptions,
              private readonly onWarning?: (message: string) => void) {
    if (!Number.isSafeInteger(tab) || tab < 1) throw new Error('Invalid RDP tab.');
    this.viewer = new RdpViewerSession(container, this, error => this.reportError(error), viewerOptions);
  }

  public get element(): HTMLCanvasElement { return this.viewer.element; }

  public async open(options: RdpOpenOptions): Promise<RdpOpenResult> {
    if (this.closed || this.generation || options.tab !== this.tab || this.opening) throw new Error('Invalid RDP open state.');
    const random = new Uint8Array(16);
    if (!globalThis.crypto?.getRandomValues) throw new Error('Secure randomness is required for RDP.');
    globalThis.crypto.getRandomValues(random);
    const requestId = Array.from(random, byte => byte.toString(16).padStart(2, '0')).join('');
    this.requestId = requestId;
    this.opening = true;
    try {
      const opened = reply(await this.api.post('/api/rdp/open', { ...options, request_id: requestId }));
      if (typeof opened.generation !== 'string' || !/^[1-9][0-9]*$/.test(opened.generation)) throw new Error('Invalid RDP generation.');
      const outcome: RdpOpenResult = {
        passwordSaved: opened.password_saved === true,
        passwordSaveError: typeof opened.password_save_error === 'string' && opened.password_save_error
          ? opened.password_save_error
          : null,
      };
      this.generation = opened.generation;
      this.unicodeInput = opened.unicode_input === true;
      for (const warningKey of ['security_warning', 'route_warning'] as const) {
        const warning = opened[warningKey];
        if (typeof warning === 'string' && warning) {
          try { this.onWarning?.(warning); } catch { /* UI callbacks cannot stop connection setup */ }
        }
      }
      if (this.closed) { this.closeRemote(); return outcome; }
      void this.poll();
      return outcome;
    } catch (error) {
      if (this.closed) return { passwordSaved: false, passwordSaveError: null };
      this.fail(error);
      throw error;
    } finally {
      this.opening = false;
      this.requestId = null;
      if (this.cancelTimer !== null) clearTimeout(this.cancelTimer);
      this.cancelTimer = null;
    }
  }
  private opening = false;

  public get supportsKeyboard(): boolean { return !this.closed && this.unicodeInput; }
  public showKeyboard(): void { if (this.supportsKeyboard) this.viewer.showKeyboard(); }
  public setTouchScrollMode(enabled: boolean): void { if (!this.closed) this.viewer.setTouchScrollMode(enabled); }
  public setTouchRightClickMode(enabled: boolean): void { if (!this.closed) this.viewer.setTouchRightClickMode(enabled); }

  public async sendInput(event: DesktopInputEvent): Promise<void> {
    if (this.closed || !this.generation) throw new Error('The RDP viewer is closed.');
    reply(await this.api.post('/api/rdp/input', { tab: this.tab, generation: this.generation, event }));
  }
  public async resize(width: number, height: number): Promise<void> {
    if (this.closed || !this.generation) throw new Error('The RDP viewer is closed.');
    // The server attempts the resize over the Display Control channel and
    // logs the outcome; applied:false (channel not ready) is not an error.
    reply(await this.api.post('/api/rdp/resize', { tab: this.tab, generation: this.generation, width, height }));
  }
  public close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    this.pending = null;
    if (this.opening && this.requestId) void this.cancelOpen(this.requestId, 0);
    this.viewer.close();
    this.closeRemote();
  }
  private async cancelOpen(requestId: string, attempts: number): Promise<void> {
    if (!this.opening || this.requestId !== requestId) return;
    try {
      const result = reply(await this.api.post('/api/rdp/cancel', { tab: this.tab, request_id: requestId }));
      // A cancel can overtake open on IPC. Retry briefly only until the matching
      // attempt is visible. A late successful open is closed separately.
      if (result.cancelled === true) return;
    } catch { /* best effort; the open deadline and late close are the fallback */ }
    if (this.opening && this.requestId === requestId && attempts < 19) {
      this.cancelTimer = setTimeout(() => { this.cancelTimer = null; void this.cancelOpen(requestId, attempts + 1); }, 100);
    }
  }
  private closeRemote(): void {
    const generation = this.generation;
    this.generation = null;
    if (generation) void this.api.post('/api/rdp/close', { tab: this.tab, generation }).catch(() => {});
  }
  private errorReported = false;
  private reportError(error: Error): void {
    if (this.errorReported) return;
    this.errorReported = true;
    try { this.onError?.(error); } catch { /* cleanup already happened */ }
  }
  private fail(value: unknown): void {
    if (this.closed) return;
    const error = value instanceof Error ? value : new Error('The RDP viewer failed.');
    this.close();
    this.reportError(error);
  }
  private async poll(): Promise<void> {
    if (this.closed || !this.generation) return;
    const current = this.pending;
    const query = new URLSearchParams({ tab: String(this.tab), generation: this.generation });
    if (current) { query.set('sequence', String(current.sequence)); query.set('offset', String(current.offset)); }
    try {
      const result = reply(await this.api.get('/api/rdp/poll?' + query.toString()));
      if (this.closed) return;
      if (result.frame === null && this.pending) throw new Error('Missing RDP frame chunk.');
      if (result.frame !== null) this.acceptChunk(result.frame);
      if (!this.closed) this.timer = setTimeout(() => { this.timer = null; void this.poll(); }, result.frame === null ? 100 : 0);
    } catch (error) { this.fail(error); }
  }
  private acceptChunk(value: unknown): void {
    const chunk = record(value);
    const sequence = integer(chunk.sequence, 0, Number.MAX_SAFE_INTEGER);
    const width = integer(chunk.width, 1, DESKTOP_MAX_DIMENSION), height = integer(chunk.height, 1, DESKTOP_MAX_DIMENSION);
    if (width * height > DESKTOP_MAX_PIXELS) throw new Error('RDP frame is too large.');
    const total = integer(chunk.total, 4, DESKTOP_MAX_PIXELS * 4);
    const offset = integer(chunk.offset, 0, total - 1);
    if (total !== width * height * 4 || typeof chunk.complete !== 'boolean') throw new Error('Invalid RDP frame size.');
    if (chunk.cursor_hidden !== undefined && typeof chunk.cursor_hidden !== 'boolean') throw new Error('Invalid RDP cursor state.');
    if (!this.pending) {
      if (offset !== 0) throw new Error('Missing RDP frame chunk.');
      this.pending = { sequence, width, height, pixels: new Uint8Array(total), offset: 0 };
    }
    const frame = this.pending;
    if (frame.sequence !== sequence || frame.width !== width || frame.height !== height || frame.offset !== offset || frame.pixels.length !== total) throw new Error('Out-of-order RDP frame chunk.');
    const bytes = decodeBoundedBase64(chunk.data, CHUNK_BYTES, { shape: invalidRdpChunk }, false);
    if (offset + bytes.length > total || chunk.complete !== (offset + bytes.length === total)) throw new Error('Invalid RDP frame chunk length.');
    frame.pixels.set(bytes, offset);
    frame.offset += bytes.length;
    if (chunk.complete) {
      this.pending = null;
      const complete: RdpDesktopFrame = { sequence, width, height, pixels: frame.pixels, cursorHidden: chunk.cursor_hidden === true };
      this.viewer.receiveFrame(complete);
      try { this.onFrame?.(); } catch { /* UI callbacks cannot stop frame processing */ }
    }
  }
}

import { DesktopFrameRenderer } from './desktop-frame-renderer.js';
import { DesktopInput, type DesktopInputEvent } from './desktop-input.js';
import { decodeBoundedBase64 } from './files.js';
import { KDRIVE_MAX_FRAME_BYTES } from './frame-limits.js';
import { KDriveFramePipeline, type KDriveDecodedImage, type KDriveFrame, type KDriveRegion } from './kdrive-frame-pipeline.js';
import { RdpSoftKeyboard } from './rdp-soft-keyboard.js';
import { RdpTouchInput } from './rdp-touch-input.js';
import { enqueueSerializedOperation, type SerializedQueueState } from './serialized-operation.js';

export interface KDriveCursorPayload {
  serial: number;
  width: number;
  height: number;
  hotX: number;
  hotY: number;
  foreground: [number, number, number];
  background: [number, number, number];
  data: Uint8Array;
  rgba?: Uint8Array;
}

export interface KDriveSelectionPayload {
  selection: number;
  format: number;
  chunkSize: number;
  first: boolean;
  last: boolean;
  compressedSize: number;
  total: number;
  data: Uint8Array;
  text?: string;
}

/** Parsed messages, not raw KDrive bytes. The Rust service bridge validates
 * headers, pre-decodes cursor RGBA pixels, and reassembles selection chunks. */
export type KDriveViewerMessage =
  | { type: 'frame'; frame: KDriveFrame }
  | { type: 'deleted-frames'; ids: readonly number[] }
  | { type: 'cursor'; cursor: KDriveCursorPayload }
  | { type: 'deleted-cursors'; ids: readonly number[] }
  | { type: 'selection'; selection: KDriveSelectionPayload }
  | { type: 'demand-selection'; selection: number }
  | { type: 'reinitialize' }
  | { type: 'keepalive' }
  | { type: 'disconnect' };

export interface KDriveViewerTransport {
  sendInput(event: DesktopInputEvent): Promise<void>;
  resize?(width: number, height: number): Promise<void>;
  close(failed?: boolean): void;
  requestMainImage(): Promise<void>;
}

export interface KDriveViewerOptions {
  /** Accessible name for the painted canvas; the host supplies its translation. */
  ariaLabel?: string;
  /** Accessible name for the touch soft keyboard; the host supplies its translation. */
  inputAriaLabel?: string;
  onError?: (error: Error) => void;
  onSelection?: (text: string, selection: number) => void;
  onSelectionDemand?: (selection: number) => void;
  decoder?: { decode(data: Uint8Array, width: number, height: number): Promise<KDriveDecodedImage> };
}

const MAX_PENDING_MESSAGES = 64;
const MAX_PENDING_INPUTS = 1024;
const MAX_PENDING_BYTES = 32 * 1024 * 1024;
const MAX_CACHED_CURSORS = 256;
const MAX_SELECTION_ACCUM = 2 * 1024 * 1024;

const invalidBase64Payload = () => new Error('Invalid base64 payload.');
const invalidBase64Encoding = () => new Error('Invalid base64 encoding.');

function unmarshalIpcMessage(input: unknown): KDriveViewerMessage {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Invalid IPC message.');
  const raw = input as Record<string, unknown>;
  const type = raw.type;
  if (type === 'keepalive' || type === 'disconnect' || type === 'reinitialize') return { type };
  if (type === 'deleted-frames' || type === 'deleted-cursors') {
    if (!Array.isArray(raw.ids)) throw new Error('Invalid deletion list.');
    return { type, ids: raw.ids.map(v => { if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error('Invalid id.'); return v; }) };
  }
  if (type === 'demand-selection') {
    if (typeof raw.selection !== 'number' || !Number.isInteger(raw.selection) || raw.selection < 0 || raw.selection > 65535) throw new Error('Invalid selection.');
    return { type: 'demand-selection', selection: raw.selection };
  }
  if (type === 'cursor') {
    const c = raw.cursor as Record<string, unknown> | undefined;
    if (!c || typeof c !== 'object') throw new Error('Invalid cursor.');
    const fg = c.foreground as number[], bg = c.background as number[];
    if (!Array.isArray(fg) || fg.length !== 3 || !Array.isArray(bg) || bg.length !== 3) throw new Error('Invalid cursor colors.');
    return {
      type: 'cursor',
      cursor: {
        serial: Number(c.serial), width: Number(c.width), height: Number(c.height),
        hotX: Number(c.hotX), hotY: Number(c.hotY),
        foreground: [fg[0]!, fg[1]!, fg[2]!], background: [bg[0]!, bg[1]!, bg[2]!],
        data: decodeBoundedBase64(c.data, 256 * 256 * 4, { shape: invalidBase64Payload, content: invalidBase64Encoding }),
        rgba: typeof c.rgba === 'string' ? decodeBoundedBase64(c.rgba, 256 * 256 * 4, { shape: invalidBase64Payload, content: invalidBase64Encoding }) : undefined,
      }
    };
  }
  if (type === 'selection') {
    const s = raw.selection as Record<string, unknown> | undefined;
    if (!s || typeof s !== 'object' || typeof s.first !== 'boolean' || typeof s.last !== 'boolean') throw new Error('Invalid selection.');
    return {
      type: 'selection',
      selection: {
        selection: Number(s.selection), format: Number(s.format), chunkSize: Number(s.chunkSize),
        first: s.first, last: s.last, compressedSize: Number(s.compressedSize), total: Number(s.total),
        data: decodeBoundedBase64(s.data, KDRIVE_MAX_FRAME_BYTES, { shape: invalidBase64Payload, content: invalidBase64Encoding }),
        text: typeof s.text === 'string' ? s.text : undefined,
      }
    };
  }
  if (type === 'frame') {
    const f = raw.frame as Record<string, unknown> | undefined;
    if (!f || typeof f !== 'object' || !Array.isArray(f.regions)) throw new Error('Invalid frame.');
    const regions: KDriveRegion[] = f.regions.map(item => {
      const r = item as Record<string, unknown>;
      if (!r || typeof r !== 'object') throw new Error('Invalid region.');
      return {
        sourceId: Number(r.sourceId), sourceX: Number(r.sourceX), sourceY: Number(r.sourceY),
        x: Number(r.x), y: Number(r.y), width: Number(r.width), height: Number(r.height),
        data: decodeBoundedBase64(r.data, KDRIVE_MAX_FRAME_BYTES, { shape: invalidBase64Payload, content: invalidBase64Encoding }),
      };
    });
    return {
      type: 'frame',
      frame: { width: Number(f.width), height: Number(f.height), x: Number(f.x), y: Number(f.y), cacheId: Number(f.cacheId), windowId: Number(f.windowId), regions }
    };
  }
  throw new Error('Unsupported KDrive viewer message.');
}

function createDomBitmapDecoder(doc: Document): { decode(data: Uint8Array, width: number, height: number): Promise<KDriveDecodedImage> } {
  return {
    async decode(data: Uint8Array, width: number, height: number): Promise<KDriveDecodedImage> {
      const view = doc.defaultView;
      if (!view || typeof view.createImageBitmap !== 'function') throw new Error('The WebView cannot decode KDrive images.');
      const mime = data.length >= 2 && data[0] === 0xff && data[1] === 0xd8 ? 'image/jpeg' : 'image/png';
      const copy = new Uint8Array(data.byteLength);
      copy.set(data);
      const blob = new view.Blob([copy], { type: mime });
      const bitmap = await view.createImageBitmap(blob, { imageOrientation: 'none', premultiplyAlpha: 'none', colorSpaceConversion: 'none' });
      try {
        if (bitmap.width !== width || bitmap.height !== height) throw new Error('Decoded KDrive image dimensions do not match.');
        const canvas = doc.createElement('canvas');
        canvas.width = width;
        canvas.height = height;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (!ctx) throw new Error('The WebView cannot read KDrive image pixels.');
        ctx.imageSmoothingEnabled = false;
        ctx.drawImage(bitmap, 0, 0);
        const pixels = ctx.getImageData(0, 0, width, height).data;
        canvas.width = 0;
        canvas.height = 0;
        return { width, height, pixels: new Uint8ClampedArray(pixels) };
      } finally {
        try { bitmap.close(); } catch { /* ignore */ }
      }
    }
  };
}

export class KDriveViewerSession {
  private readonly renderer: DesktopFrameRenderer;
  private readonly input: DesktopInput;
  private readonly touchInput: RdpTouchInput;
  private softKeyboard: RdpSoftKeyboard | null = null;
  private ready = false;
  private readonly frames: KDriveFramePipeline;
  private readonly cursorCache = new Map<number, string>();
  private activeCursorSerial: number | null = null;
  private selectionChunks: Uint8Array[] = [];
  private selectionBytes = 0;
  private activeSelection: number | null = null;
  private closed = false;
  private chain: Promise<void> = Promise.resolve();
  private readonly inputQueue: SerializedQueueState = {
    chain: Promise.resolve(),
    pending: 0,
  };
  private pendingMessages = 0;
  private pendingBytes = 0;
  private cancelMainRequest: ((error: Error) => void) | null = null;

  constructor(container: HTMLElement, private readonly transport: KDriveViewerTransport,
              private readonly options: KDriveViewerOptions = {}) {
    this.renderer = new DesktopFrameRenderer(container, options.ariaLabel);
    this.frames = new KDriveFramePipeline(options.decoder ?? createDomBitmapDecoder(container.ownerDocument), this.renderer);
    const send = (event: DesktopInputEvent): void => {
      if (this.closed) return;
      void this.enqueueTransport(() => transport.sendInput(event)).catch(() => {});
    };
    this.input = new DesktopInput(this.renderer, send);
    this.touchInput = new RdpTouchInput(this.renderer, send, () => this.softKeyboard?.focused === true);
  }

  public get element(): HTMLCanvasElement { return this.renderer.element; }

  /** Whether the touch soft keyboard is available (KDrive translates text). */
  public get supportsKeyboard(): boolean { return !this.closed; }

  /** Focus the touch soft keyboard; call from a user gesture. */
  public showKeyboard(): void {
    if (this.closed || !this.ready) return;
    if (!this.softKeyboard) this.softKeyboard = new RdpSoftKeyboard(this.element.parentElement ?? this.element, event => {
      if (this.closed) return;
      void this.enqueueTransport(() => this.transport.sendInput(event)).catch(() => {});
    }, () => this.fail(), this.options.inputAriaLabel);
    this.softKeyboard.show();
  }

  public setTouchScrollMode(enabled: boolean): void {
    if (!this.closed) this.touchInput.setScrollMode(enabled);
  }

  public setTouchRightClickMode(enabled: boolean): void {
    if (!this.closed) this.touchInput.setRightClickMode(enabled);
  }

  private enqueueTransport(op: () => Promise<void>): Promise<void> {
    return enqueueSerializedOperation(this.inputQueue, op, {
      limit: MAX_PENDING_INPUTS,
      closedMessage: 'KDrive viewer is closed.',
      limitMessage: 'KDrive input queue limit exceeded.',
      isClosed: () => this.closed,
      onError: () => this.fail(),
    });
  }

  public resize(width: number, height: number): Promise<void> {
    if (this.closed) return Promise.reject(new Error('KDrive viewer is closed.'));
    if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1 || width > 8192 || height > 8192 || width * height > 16777216) {
      return Promise.reject(new Error('Invalid KDrive geometry.'));
    }
    return this.enqueueTransport(async () => {
      if (this.transport.resize) await this.transport.resize(width, height);
    });
  }

  public receiveIpc(value: unknown): Promise<void> {
    if (this.closed) return Promise.reject(new Error('KDrive viewer is closed.'));
    try { return this.receive(unmarshalIpcMessage(value)); }
    catch {
      this.fail();
      return Promise.reject(new Error('Invalid KDrive viewer message.'));
    }
  }

  public receive(message: KDriveViewerMessage): Promise<void> {
    if (this.closed) return Promise.reject(new Error('KDrive viewer is closed.'));
    let copy: KDriveViewerMessage;
    let bytes = 0;
    try {
      if (!message || typeof message !== 'object') throw new Error('Invalid message.');
      if (message.type === 'frame') {
        const frame = message.frame;
        if (!frame || !Array.isArray(frame.regions) || frame.regions.length > 64) throw new Error('Invalid frame.');
        for (const region of frame.regions) {
          if (!region || !(region.data instanceof Uint8Array)) throw new Error('Invalid region.');
          bytes += region.data.byteLength;
          if (bytes > KDRIVE_MAX_FRAME_BYTES) throw new Error('Frame exceeds limit.');
        }
        if (this.pendingBytes + bytes > MAX_PENDING_BYTES) throw new Error('Input exceeds limit.');
        copy = { type: 'frame', frame: { ...frame, regions: frame.regions.map(region => ({ ...region, data: region.data.slice() })) } };
      } else if (message.type === 'deleted-frames' || message.type === 'deleted-cursors') {
        if (!Array.isArray(message.ids) || message.ids.length > 65536) throw new Error('Invalid deletion.');
        bytes = message.ids.length * 4;
        if (this.pendingBytes + bytes > MAX_PENDING_BYTES) throw new Error('Input exceeds limit.');
        copy = { type: message.type, ids: [...message.ids] };
      } else if (message.type === 'cursor') {
        const cur = message.cursor;
        if (!cur || !(cur.data instanceof Uint8Array) || cur.width < 1 || cur.width > 256 || cur.height < 1 || cur.height > 256) {
          throw new Error('Invalid cursor.');
        }
        bytes = cur.data.byteLength;
        if (bytes > 256 * 256 * 4 || this.pendingBytes + bytes > MAX_PENDING_BYTES) throw new Error('Input exceeds limit.');
        copy = { type: 'cursor', cursor: { ...cur, foreground: [...cur.foreground] as [number, number, number], background: [...cur.background] as [number, number, number], data: cur.data.slice(), rgba: cur.rgba?.slice() } };
      } else if (message.type === 'selection') {
        const sel = message.selection;
        if (!sel || !(sel.data instanceof Uint8Array) || sel.data.byteLength > MAX_SELECTION_ACCUM) {
          throw new Error('Invalid selection.');
        }
        bytes = sel.data.byteLength;
        if (this.pendingBytes + bytes > MAX_PENDING_BYTES) throw new Error('Input exceeds limit.');
        copy = { type: 'selection', selection: { ...sel, data: sel.data.slice() } };
      } else if (message.type === 'demand-selection') {
        if (!Number.isInteger(message.selection) || message.selection < 0 || message.selection > 65535) throw new Error('Invalid selection demand.');
        copy = { type: 'demand-selection', selection: message.selection };
      } else if (message.type === 'reinitialize' || message.type === 'keepalive' || message.type === 'disconnect') {
        copy = { type: message.type };
      } else throw new Error('Unsupported message.');
      if (this.pendingMessages >= MAX_PENDING_MESSAGES) throw new Error('Input exceeds limit.');
    } catch {
      this.fail();
      return Promise.reject(new Error('Invalid KDrive viewer message.'));
    }
    this.pendingMessages++; this.pendingBytes += bytes;
    const work = this.chain.then(async () => {
      if (this.closed) throw new Error('KDrive viewer is closed.');
      if (copy.type === 'frame') {
        await this.frames.apply(copy.frame);
        if (this.closed) throw new Error('KDrive viewer is closed.');
        if (copy.frame.cacheId === 0 && copy.frame.x === -1 && copy.frame.y === -1) {
          this.ready = true;
          this.input.setEnabled(true);
          this.touchInput.setEnabled(true);
        }
      } else if (copy.type === 'deleted-frames') {
        this.frames.deleteFrames(copy.ids);
      } else if (copy.type === 'cursor') {
        this.applyCursor(copy.cursor);
      } else if (copy.type === 'deleted-cursors') {
        for (const id of copy.ids) {
          this.cursorCache.delete(id);
          if (this.activeCursorSerial === id) {
            this.activeCursorSerial = null;
            this.element.style.cursor = 'default';
          }
        }
      } else if (copy.type === 'selection') {
        this.applySelection(copy.selection);
      } else if (copy.type === 'demand-selection') {
        try { this.options.onSelectionDemand?.(copy.selection); } catch { /* ignore UI callback error */ }
      } else if (copy.type === 'reinitialize') {
        this.ready = false;
        this.input.setEnabled(false);
        this.touchInput.setEnabled(false);
        this.softKeyboard?.destroy();
        this.softKeyboard = null;
        this.frames.reset();
        await this.requestMainImage();
      } else if (copy.type === 'disconnect') {
        throw new Error('KDrive server disconnected.');
      }
    }).catch(error => {
      if (!this.closed) this.fail();
      throw error;
    }).finally(() => { this.pendingMessages--; this.pendingBytes -= bytes; });
    this.chain = work.catch(() => {});
    return work;
  }

  private applyCursor(cursor: KDriveCursorPayload): void {
    let css = this.cursorCache.get(cursor.serial);
    if (!css && cursor.data.byteLength > 0) {
      const pixels = cursor.rgba && cursor.rgba.byteLength === cursor.width * cursor.height * 4
        ? new Uint8ClampedArray(cursor.rgba)
        : decodeCursorFallback(cursor);
      if (pixels) {
        try {
          const doc = this.element.ownerDocument;
          const canvas = doc.createElement('canvas');
          canvas.width = cursor.width;
          canvas.height = cursor.height;
          const ctx = canvas.getContext('2d');
          if (ctx && typeof ctx.createImageData === 'function' && typeof ctx.putImageData === 'function' && typeof canvas.toDataURL === 'function') {
            const img = ctx.createImageData(cursor.width, cursor.height);
            img.data.set(pixels);
            ctx.putImageData(img, 0, 0);
            const url = canvas.toDataURL('image/png');
            if (typeof url === 'string' && url.startsWith('data:image/png')) {
              css = `url(${url}) ${cursor.hotX} ${cursor.hotY}, default`;
            }
          }
        } catch {
          css = undefined;
        }
      }
      if (css) {
        if (this.cursorCache.size >= MAX_CACHED_CURSORS) {
          const oldest = this.cursorCache.keys().next().value;
          if (oldest !== undefined) this.cursorCache.delete(oldest);
        }
        this.cursorCache.set(cursor.serial, css);
      }
    }
    if (css) {
      this.activeCursorSerial = cursor.serial;
      this.element.style.cursor = css;
    }
  }

  private applySelection(sel: KDriveSelectionPayload): void {
    const reset = () => {
      this.selectionChunks = [];
      this.selectionBytes = 0;
      this.activeSelection = null;
    };
    if (typeof sel.text === 'string' && sel.first && sel.last) {
      reset();
      try { this.options.onSelection?.(sel.text, sel.selection); } catch { /* ignore UI callback error */ }
      return;
    }
    if (sel.format !== 0 || sel.compressedSize !== 0) { reset(); return; }
    if (sel.first) {
      reset();
      this.activeSelection = sel.selection;
    }
    if (this.activeSelection !== sel.selection || this.selectionBytes + sel.data.byteLength > MAX_SELECTION_ACCUM) {
      reset();
      return;
    }
    this.selectionChunks.push(sel.data);
    this.selectionBytes += sel.data.byteLength;
    if (sel.last) {
      const merged = new Uint8Array(this.selectionBytes);
      let offset = 0;
      for (const chunk of this.selectionChunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      reset();
      const text = new TextDecoder('utf-8', { fatal: false }).decode(merged);
      try { this.options.onSelection?.(text, sel.selection); } catch { /* ignore UI callback error */ }
    }
  }

  private async requestMainImage(): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const interrupted = new Promise<never>((_resolve, reject) => {
      this.cancelMainRequest = reject;
      timer = setTimeout(() => reject(new Error('KDrive main image request timed out.')), 10000);
    });
    const request = Promise.resolve().then(() => {
      if (this.closed) throw new Error('KDrive viewer is closed.');
      return this.transport.requestMainImage();
    });
    try { await Promise.race([request, interrupted]); }
    finally { if (timer !== undefined) clearTimeout(timer); this.cancelMainRequest = null; }
  }

  public close(): void { this.closeInternal(false); }

  private closeInternal(failed: boolean): void {
    if (this.closed) return;
    this.closed = true;
    this.ready = false;
    this.cancelMainRequest?.(new Error('KDrive viewer is closed.'));
    this.input.destroy();
    this.touchInput.destroy();
    this.softKeyboard?.destroy();
    this.softKeyboard = null;
    try { this.frames.reset(); } catch { /* frame is still decoding */ }
    this.renderer.destroy();
    try { this.transport.close(failed); } catch { /* cleanup is best-effort */ }
  }

  private fail(): void {
    if (this.closed) return;
    this.closeInternal(true);
    try { this.options.onError?.(new Error('The KDrive viewer session ended.')); } catch { /* UI callbacks cannot prevent cleanup */ }
  }
}

function decodeCursorFallback(cursor: KDriveCursorPayload): Uint8ClampedArray | null {
  const rgbaCount = cursor.width * cursor.height * 4;
  if (cursor.data.byteLength !== rgbaCount) return null;
  const out = new Uint8ClampedArray(rgbaCount);
  for (let i = 0; i < rgbaCount; i += 4) {
    out[i] = cursor.data[i + 2]!;
    out[i + 1] = cursor.data[i + 1]!;
    out[i + 2] = cursor.data[i]!;
    out[i + 3] = cursor.data[i + 3]!;
  }
  return out;
}

import { DesktopFrameRenderer } from './desktop-frame-renderer.js';
import { DesktopInput, type DesktopInputEvent } from './desktop-input.js';
import { RdpTouchInput } from './rdp-touch-input.js';
import { RdpSoftKeyboard } from './rdp-soft-keyboard.js';

/** A complete, decoded RGBA desktop image, produced by the RDP backend. */
export interface RdpDesktopFrame {
  sequence: number;
  width: number;
  height: number;
  pixels: Uint8Array | Uint8ClampedArray;
}

/** The backend owns the RDP connection and releases all input on close. */
export interface RdpViewerTransport {
  sendInput(event: DesktopInputEvent): Promise<void>;
  resize(width: number, height: number): Promise<void>;
  close(): void;
}

const MAX_PENDING_INPUT = 256;
const MAX_DIMENSION = 8192;
const MAX_PIXELS = 16_777_216;

/**
 * The WebView surface for a single decoded RDP session. It does not implement
 * RDP or authentication: the owner must connect a real protocol backend and
 * deliver complete frames. Input stays disabled until the first frame arrives.
 */
export class RdpViewerSession {
  private readonly renderer: DesktopFrameRenderer;
  private readonly input: DesktopInput;
  private readonly touchInput: RdpTouchInput;
  private inputChain: Promise<void> = Promise.resolve();
  private pendingInput = 0;
  private softKeyboard: RdpSoftKeyboard | null = null;
  private ready = false;
  private readonly send: (event: DesktopInputEvent) => void;
  private closed = false;

  constructor(private readonly container: HTMLElement, private readonly transport: RdpViewerTransport,
              private readonly onError?: (error: Error) => void) {
    this.renderer = new DesktopFrameRenderer(container);
    this.send = (event: DesktopInputEvent) => {
      if (!this.closed) void this.enqueue(() => this.transport.sendInput(event)).catch(() => {});
    };
    this.input = new DesktopInput(this.renderer, this.send);
    this.touchInput = new RdpTouchInput(this.renderer, this.send, () => this.softKeyboard?.focused === true);
  }

  public get element(): HTMLCanvasElement { return this.renderer.element; }

  /** Full images can replace older ones without depending on a missing delta. */
  public receiveFrame(frame: RdpDesktopFrame): void {
    if (this.closed) throw new Error('The RDP viewer is closed.');
    try {
      if (!frame || !Number.isSafeInteger(frame.width) || !Number.isSafeInteger(frame.height) ||
          frame.width < 1 || frame.height < 1 || frame.width > MAX_DIMENSION || frame.height > MAX_DIMENSION ||
          frame.width * frame.height > MAX_PIXELS) throw new Error('Invalid RDP desktop dimensions.');
      const result = this.renderer.render({
        sequence: frame.sequence, width: frame.width, height: frame.height, keyframe: true,
        rectangles: [{ x: 0, y: 0, width: frame.width, height: frame.height, pixels: frame.pixels }],
      });
      if (result === 'painted') {
        this.ready = true;
        this.input.setEnabled(true);
        this.touchInput.setEnabled(true);
      }
    } catch (error) {
      this.fail(error);
      throw error;
    }
  }

  /** Call from a user gesture after the server has accepted Unicode input. */
  public showKeyboard(): void {
    if (this.closed || !this.ready) return;
    if (!this.softKeyboard) this.softKeyboard = new RdpSoftKeyboard(this.container, this.send, error => this.fail(error));
    this.softKeyboard.show();
  }

  public setTouchScrollMode(enabled: boolean): void {
    if (!this.closed) this.touchInput.setScrollMode(enabled);
  }
  public setTouchRightClickMode(enabled: boolean): void {
    if (!this.closed) this.touchInput.setRightClickMode(enabled);
  }

  /** Serialize resizing with input so it cannot overtake already queued events. */
  public resize(width: number, height: number): Promise<void> {
    if (this.closed) return Promise.reject(new Error('The RDP viewer is closed.'));
    if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1 ||
        width > MAX_DIMENSION || height > MAX_DIMENSION || width * height > MAX_PIXELS) {
      return Promise.reject(new Error('Invalid RDP desktop dimensions.'));
    }
    return this.enqueue(() => this.transport.resize(width, height));
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    // The transport must release remote input when it closes; queued input is
    // not sent after shutdown and must not keep the session alive.
    this.softKeyboard?.destroy();
    this.softKeyboard = null;
    this.touchInput.destroy();
    this.input.destroy();
    this.renderer.destroy();
    try { this.transport.close(); } catch { /* Cleanup is best effort. */ }
  }

  private enqueue(operation: () => Promise<void>): Promise<void> {
    if (this.closed) return Promise.reject(new Error('The RDP viewer is closed.'));
    if (this.pendingInput >= MAX_PENDING_INPUT) {
      const error = new Error('The RDP input queue is full.');
      this.fail(error);
      return Promise.reject(error);
    }
    this.pendingInput++;
    const next = this.inputChain.then(async () => {
      if (this.closed) throw new Error('The RDP viewer is closed.');
      await operation();
    }).catch(error => {
      if (!this.closed) this.fail(error);
      throw error;
    }).finally(() => { this.pendingInput--; });
    this.inputChain = next.catch(() => {});
    return next;
  }

  private fail(value: unknown): void {
    if (this.closed) return;
    const error = value instanceof Error ? value : new Error('The RDP viewer failed.');
    this.close();
    try { this.onError?.(error); } catch { /* UI callbacks cannot prevent cleanup. */ }
  }
}

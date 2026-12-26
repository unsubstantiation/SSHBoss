import { DesktopFrameRenderer } from './desktop-frame-renderer.js';
import { DesktopInput, type DesktopInputEvent } from './desktop-input.js';
import { isDesktopFrameSize } from './frame-limits.js';
import { RdpTouchInput } from './rdp-touch-input.js';
import { RdpSoftKeyboard } from './rdp-soft-keyboard.js';
import { enqueueSerializedOperation, type SerializedQueueState } from './serialized-operation.js';

/** A complete, decoded RGBA desktop image, produced by the RDP backend. */
export interface RdpDesktopFrame {
  sequence: number;
  width: number;
  height: number;
  pixels: Uint8Array | Uint8ClampedArray;
  /**
   * Whether the server's software-rendered pointer is drawn into `pixels`.
   * While it is, the local CSS cursor is hidden so the two do not double up.
   */
  cursorHidden?: boolean;
}

/** The backend owns the RDP connection and releases all input on close. */
export interface RdpViewerTransport {
  sendInput(event: DesktopInputEvent): Promise<void>;
  resize(width: number, height: number): Promise<void>;
  close(): void;
}

const MAX_PENDING_INPUT = 256;

/** Accessible names for the canvas and the soft keyboard; the host supplies translations. */
export interface RdpViewerOptions {
  canvasAriaLabel?: string;
  inputAriaLabel?: string;
}

/**
 * The WebView surface for a single decoded RDP session. It does not implement
 * RDP or authentication: the owner must connect a real protocol backend and
 * deliver complete frames. Input stays disabled until the first frame arrives.
 */
export class RdpViewerSession {
  private readonly renderer: DesktopFrameRenderer;
  private readonly input: DesktopInput;
  private readonly touchInput: RdpTouchInput;
  private readonly inputQueue: SerializedQueueState = {
    chain: Promise.resolve(),
    pending: 0,
  };
  private softKeyboard: RdpSoftKeyboard | null = null;
  private ready = false;
  private readonly send: (event: DesktopInputEvent) => void;
  private closed = false;

  constructor(private readonly container: HTMLElement, private readonly transport: RdpViewerTransport,
              private readonly onError?: (error: Error) => void,
              private readonly viewerOptions: RdpViewerOptions = {}) {
    this.renderer = new DesktopFrameRenderer(container, this.viewerOptions.canvasAriaLabel);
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
      if (!frame || !isDesktopFrameSize(frame.width, frame.height)) throw new Error('Invalid RDP desktop dimensions.');
      if (frame.cursorHidden !== undefined && typeof frame.cursorHidden !== 'boolean') throw new Error('Invalid RDP cursor state.');
      const result = this.renderer.render({
        sequence: frame.sequence, width: frame.width, height: frame.height, keyframe: true,
        rectangles: [{ x: 0, y: 0, width: frame.width, height: frame.height, pixels: frame.pixels }],
      });
      if (result === 'painted') {
        this.ready = true;
        this.input.setEnabled(true);
        this.touchInput.setEnabled(true);
        // The server pointer is composited into the pixels; hide the local
        // cursor while it is drawn (and restore it for system pointers).
        this.element.style.cursor = frame.cursorHidden === true ? 'none' : '';
      }
    } catch (error) {
      this.fail(error);
      throw error;
    }
  }

  /** Call from a user gesture after the server has accepted Unicode input. */
  public showKeyboard(): void {
    if (this.closed || !this.ready) return;
    if (!this.softKeyboard) this.softKeyboard = new RdpSoftKeyboard(this.container, this.send, error => this.fail(error), this.viewerOptions.inputAriaLabel);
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
    if (!isDesktopFrameSize(width, height)) {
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
    return enqueueSerializedOperation(this.inputQueue, operation, {
      limit: MAX_PENDING_INPUT,
      closedMessage: 'The RDP viewer is closed.',
      limitMessage: 'The RDP input queue is full.',
      isClosed: () => this.closed,
      onError: error => this.fail(error),
    });
  }

  private fail(value: unknown): void {
    if (this.closed) return;
    const error = value instanceof Error ? value : new Error('The RDP viewer failed.');
    this.close();
    try { this.onError?.(error); } catch { /* UI callbacks cannot prevent cleanup. */ }
  }
}

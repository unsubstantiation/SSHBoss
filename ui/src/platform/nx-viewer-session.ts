import {
  KDriveViewerSession,
  type KDriveViewerOptions,
  type KDriveViewerTransport,
} from './kdrive-viewer-session.js';

/**
 * Browser viewer for NX (nxagent) sessions rendered into a private Xvfb
 * display by the service. The service emits the same frame/selection
 * messages as the KDrive bridge, except frame regions carry raw RGBA
 * pixels instead of JPEG/PNG, so this wrapper only swaps the region
 * decoder; input, clipboard, touch, and the soft keyboard reuse the
 * KDrive viewer wholesale.
 */
export class NxViewerSession {
  private readonly inner: KDriveViewerSession;

  constructor(container: HTMLElement, transport: KDriveViewerTransport,
              options: KDriveViewerOptions = {}) {
    this.inner = new KDriveViewerSession(container, transport, {
      ...options,
      decoder: {
        async decode(data: Uint8Array, width: number, height: number) {
          if (data.byteLength !== width * height * 4) {
            throw new Error('NX frame size mismatch.');
          }
          return { width, height, pixels: new Uint8ClampedArray(data) };
        },
      },
    });
  }

  public get element(): HTMLCanvasElement { return this.inner.element; }

  /** Whether the touch soft keyboard is available (NX input translates text). */
  public get supportsKeyboard(): boolean { return this.inner.supportsKeyboard; }

  /** Focus the touch soft keyboard; call from a user gesture. */
  public showKeyboard(): void { this.inner.showKeyboard(); }

  public setTouchScrollMode(enabled: boolean): void { this.inner.setTouchScrollMode(enabled); }

  public setTouchRightClickMode(enabled: boolean): void { this.inner.setTouchRightClickMode(enabled); }

  public resize(width: number, height: number): Promise<void> { return this.inner.resize(width, height); }

  public receiveIpc(value: unknown): Promise<void> { return this.inner.receiveIpc(value); }

  public close(): void { this.inner.close(); }
}

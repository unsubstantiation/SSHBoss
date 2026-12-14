import type { DesktopFrameRenderer } from './desktop-frame-renderer.js';
import type { DesktopInputEvent } from './desktop-input.js';

type Point = { x: number; y: number };

/** One-finger touch clicks and drags, or scrolls in the explicit scroll mode. */
export class RdpTouchInput {
  private readonly canvas: HTMLCanvasElement;
  private readonly view: Window | null;
  private activeId: number | null = null;
  private lastPoint: Point | null = null;
  private lastClient: Point | null = null;
  private scrollMode = false;
  private rightClickMode = false;
  private enabled = false;
  private destroyed = false;
  private readonly oldTouchAction: string;

  constructor(private readonly renderer: DesktopFrameRenderer, private readonly send: (event: DesktopInputEvent) => void,
              private readonly keepKeyboardFocus: () => boolean = () => false) {
    this.canvas = renderer.element;
    this.view = this.canvas.ownerDocument.defaultView;
    this.oldTouchAction = this.canvas.style.touchAction;
    this.canvas.style.touchAction = 'none';
    this.canvas.addEventListener('touchstart', this.start, { passive: false });
    this.canvas.addEventListener('touchmove', this.move, { passive: false });
    this.canvas.addEventListener('touchend', this.end, { passive: false });
    this.canvas.addEventListener('touchcancel', this.end, { passive: false });
    this.canvas.addEventListener('blur', this.release);
    this.view?.addEventListener('blur', this.release);
  }

  public setEnabled(enabled: boolean): void {
    if (this.destroyed || this.enabled === enabled) return;
    if (!enabled) this.release();
    this.enabled = enabled;
  }

  /** Changing modes releases an active drag before accepting a new gesture. */
  public setScrollMode(enabled: boolean): void {
    if (this.destroyed || this.scrollMode === enabled) return;
    this.release();
    this.scrollMode = enabled;
  }

  public setRightClickMode(enabled: boolean): void {
    if (this.destroyed || this.rightClickMode === enabled) return;
    this.release();
    this.rightClickMode = enabled;
  }

  public destroy(): void {
    if (this.destroyed) return;
    this.release();
    this.enabled = false;
    this.destroyed = true;
    this.canvas.removeEventListener('touchstart', this.start);
    this.canvas.removeEventListener('touchmove', this.move);
    this.canvas.removeEventListener('touchend', this.end);
    this.canvas.removeEventListener('touchcancel', this.end);
    this.canvas.removeEventListener('blur', this.release);
    this.view?.removeEventListener('blur', this.release);
    this.canvas.style.touchAction = this.oldTouchAction;
  }

  private touch(list: TouchList, id: number): Touch | null {
    for (let i = 0; i < list.length; i++) {
      const touch = list[i];
      if (touch && touch.identifier === id) return touch;
    }
    return null;
  }

  private readonly start = (event: TouchEvent): void => {
    if (!this.enabled || this.destroyed) return;
    // Ignore additional contacts while consuming them to avoid synthesizing a
    // mouse click or accidentally changing the finger controlling a drag.
    if (this.activeId !== null) { event.preventDefault(); return; }
    const touch = event.changedTouches[0];
    if (!touch) return;
    const point = this.renderer.remotePoint(touch.clientX, touch.clientY);
    if (!point) return;
    // Keep the Android IME open while choosing a remote field or dragging.
    if (!this.keepKeyboardFocus()) {
      this.canvas.focus();
      if (this.canvas.ownerDocument.activeElement !== this.canvas) return;
    }
    this.activeId = touch.identifier;
    this.lastPoint = point;
    this.lastClient = { x: touch.clientX, y: touch.clientY };
    if (!this.scrollMode) this.send({ type: 'button', down: true, button: this.rightClickMode ? 2 : 0, ...point });
    event.preventDefault();
  };

  private readonly move = (event: TouchEvent): void => {
    if (!this.enabled || this.activeId === null) return;
    const touch = this.touch(event.changedTouches, this.activeId);
    if (touch) {
      const point = this.renderer.remotePoint(touch.clientX, touch.clientY, true);
      if (point && this.scrollMode && this.lastClient) {
        const deltaX = this.lastClient.x - touch.clientX;
        const deltaY = this.lastClient.y - touch.clientY;
        this.lastClient = { x: touch.clientX, y: touch.clientY };
        this.lastPoint = point;
        if (Number.isFinite(deltaX) && Number.isFinite(deltaY) && (deltaX !== 0 || deltaY !== 0)) {
          this.send({ type: 'scroll', ...point, deltaX, deltaY, deltaMode: 0 });
        }
      } else if (point && (!this.lastPoint || point.x !== this.lastPoint.x || point.y !== this.lastPoint.y)) {
        this.lastPoint = point;
        this.send({ type: 'pointer', ...point });
      }
    }
    event.preventDefault();
  };

  private readonly end = (event: TouchEvent): void => {
    if (!this.enabled || this.activeId === null) return;
    const touch = this.touch(event.changedTouches, this.activeId);
    if (touch) {
      this.lastPoint = this.renderer.remotePoint(touch.clientX, touch.clientY, true) ?? this.lastPoint;
      this.release();
    }
    event.preventDefault();
  };

  private readonly release = (): void => {
    if (this.activeId === null) return;
    const point = this.lastPoint;
    this.activeId = null;
    this.lastPoint = null;
    this.lastClient = null;
    if (point && !this.scrollMode) this.send({ type: 'button', down: false, button: this.rightClickMode ? 2 : 0, ...point });
  };
}

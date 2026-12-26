import type { DesktopInputEvent } from './desktop-input.js';

/** Text entry for touch devices. Composition stays local until committed. */
export class RdpSoftKeyboard {
  private readonly field: HTMLTextAreaElement;
  private composing = false;
  private destroyed = false;
  constructor(container: HTMLElement, private readonly send: (event: DesktopInputEvent) => void,
              private readonly fail: (error: Error) => void, ariaLabel = 'RDP input') {
    const field = container.ownerDocument.createElement('textarea');
    this.field = field;
    field.setAttribute('aria-label', ariaLabel);
    field.setAttribute('autocapitalize', 'off');
    field.setAttribute('autocomplete', 'off');
    field.setAttribute('autocorrect', 'off');
    field.setAttribute('spellcheck', 'false');
    field.style.cssText = 'position:absolute;width:1px;height:1px;padding:0;border:0;opacity:0;overflow:hidden;resize:none;';
    field.addEventListener('compositionstart', this.startComposition);
    field.addEventListener('compositionend', this.endComposition);
    field.addEventListener('input', this.input);
    field.addEventListener('beforeinput', this.beforeInput);
    field.addEventListener('keydown', this.keyDown);
    container.appendChild(field);
  }
  public get focused(): boolean {
    return !this.destroyed && this.field.ownerDocument.activeElement === this.field;
  }
  /** Focus from a user gesture; Android's back button can dismiss the IME. */
  public show(): void {
    if (!this.destroyed) this.field.focus();
  }
  public destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.field.value = '';
    this.field.remove();
  }
  private readonly startComposition = (): void => { this.composing = true; };
  private readonly endComposition = (): void => { this.composing = false; this.flush(); };
  private readonly input = (event: Event): void => {
    if (!this.composing && !(event as InputEvent).isComposing) this.flush();
  };
  private readonly beforeInput = (event: InputEvent): void => {
    if (this.composing || event.isComposing) return;
    const code = event.inputType === 'deleteContentBackward' ? 'Backspace'
      : event.inputType === 'deleteContentForward' ? 'Delete'
      : event.inputType === 'insertLineBreak' || event.inputType === 'insertParagraph' ? 'Enter' : null;
    if (code && (event.cancelable || code === 'Backspace' || code === 'Delete')) {
      if (event.cancelable) event.preventDefault();
      this.press(code);
    }
  };
  private readonly keyDown = (event: KeyboardEvent): void => {
    if (this.composing || event.isComposing || event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return;
    const code = ['Enter', 'Backspace', 'Delete', 'Tab', 'Escape', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key) ? event.key : null;
    if (code) { event.preventDefault(); this.press(code); }
  };
  private press(code: string): void {
    const key = { type: 'key' as const, code, key: code, location: 0, repeat: false };
    this.send({ ...key, down: true });
    this.send({ ...key, down: false });
  }
  private flush(): void {
    const text = this.field.value.replace(/\r\n/g, '\n');
    this.field.value = '';
    if (!text) return;
    // Bound both memory and queued writes; never truncate an IME commit.
    if (text.length > 512) { this.fail(new Error('RDP text input is too long.')); return; }
    if (Array.from(text).some(char => (/\p{Cc}/u.test(char) && !['\r', '\n', '\t', '\b', '\x7f'].includes(char)) || (char.length === 1 && char.charCodeAt(0) >= 0xd800 && char.charCodeAt(0) <= 0xdfff))) {
      this.fail(new Error('Unsupported character in RDP text input.')); return;
    }
    let chunk = '';
    const emit = () => { if (chunk) { this.send({ type: 'text', text: chunk }); chunk = ''; } };
    for (const char of text) {
      if (char === '\r' || char === '\n' || char === '\t' || char === '\b' || char === '\x7f') {
        emit();
        this.press(char === '\t' ? 'Tab' : char === '\b' || char === '\x7f' ? 'Backspace' : 'Enter');
      } else {
        if (chunk.length + char.length > 32) emit();
        chunk += char;
      }
    }
    emit();
  }
}

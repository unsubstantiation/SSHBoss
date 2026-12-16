/** Typed delegated input actions for controls in the shared HTML page. */

export type InputActionTarget = HTMLInputElement | HTMLTextAreaElement;
export type InputActionHandler = (target: InputActionTarget) => void;

export function bindInputActionEvents(
  root: Document,
  handlers: Readonly<Record<string, InputActionHandler>>,
): () => void {
  const onInput = (event: Event): void => {
    const eventTarget = event.target as Element | null;
    if (!eventTarget || typeof eventTarget.closest !== 'function') return;
    const target = eventTarget.closest<HTMLElement>('[data-input-action]');
    if (!target || !root.documentElement.contains(target)) return;
    if (target.tagName !== 'INPUT' && target.tagName !== 'TEXTAREA') return;

    const action = target.getAttribute('data-input-action');
    if (!action || !Object.prototype.hasOwnProperty.call(handlers, action)) return;
    const handler = handlers[action];
    if (typeof handler !== 'function') return;
    handler(target as InputActionTarget);
  };

  root.addEventListener('input', onInput);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('input', onInput);
  };
}

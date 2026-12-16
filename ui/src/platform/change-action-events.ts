/** Typed delegated change actions for form controls in the shared HTML page. */

export type ChangeActionTarget = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
export type ChangeActionHandler = (target: ChangeActionTarget, event: Event) => void;

export function bindChangeActionEvents(
  root: Document,
  handlers: Readonly<Record<string, ChangeActionHandler>>,
): () => void {
  const onChange = (event: Event): void => {
    const eventTarget = event.target as Element | null;
    if (!eventTarget || typeof eventTarget.closest !== 'function') return;
    const target = eventTarget.closest<HTMLElement>('[data-change-action]');
    if (!target || !root.documentElement.contains(target)) return;
    if (target.tagName !== 'INPUT' && target.tagName !== 'SELECT' && target.tagName !== 'TEXTAREA') return;

    const action = target.getAttribute('data-change-action');
    if (!action || !Object.prototype.hasOwnProperty.call(handlers, action)) return;
    const handler = handlers[action];
    if (typeof handler !== 'function') return;
    handler(target as ChangeActionTarget, event);
  };

  root.addEventListener('change', onChange);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('change', onChange);
  };
}

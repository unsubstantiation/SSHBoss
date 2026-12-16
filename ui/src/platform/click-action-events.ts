/** Typed delegated click actions for discrete controls in the shared page. */

export type ClickActionHandler = (target: HTMLElement, event: MouseEvent) => unknown;

export function bindClickActionEvents(
  root: Document,
  handlers: Readonly<Record<string, ClickActionHandler>>,
): () => void {
  const onClick = (event: MouseEvent): void => {
    const path = event.composedPath();
    if (!path.includes(root)) return;

    // Use the dispatch path rather than walking from event.target. A child
    // click handler may replace its row before the event reaches Document,
    // but the original bubbling path still includes the pane-level action.
    for (const node of path) {
      if (node === root) break;
      const trigger = node as Element;
      if (!trigger || typeof trigger.getAttribute !== 'function') continue;
      const action = trigger.getAttribute('data-click-action');
      if (!action || !Object.prototype.hasOwnProperty.call(handlers, action)) continue;
      const handler = handlers[action];
      if (typeof handler === 'function' && handler(trigger as HTMLElement, event) === false) {
        event.preventDefault();
      }
    }
  };

  root.addEventListener('click', onClick);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('click', onClick);
  };
}

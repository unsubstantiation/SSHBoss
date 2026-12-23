/** Typed delegated click actions for discrete controls in the shared page. */

import { actionHandler } from './delegated-events.js';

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
      const handler = actionHandler(trigger, 'data-click-action', handlers);
      if (handler && handler(trigger as HTMLElement, event) === false) {
        event.preventDefault();
      }
    }
  };

  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}

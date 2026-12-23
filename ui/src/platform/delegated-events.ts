/** Document-level listeners for controls marked with a `data-` attribute. */

/**
 * Calls `listener` for `type` events that start inside an element matching
 * `selector`, with that element. The returned function removes the listener.
 */
export function delegateEvent<K extends keyof DocumentEventMap>(
  root: Document,
  type: K,
  selector: string,
  listener: (trigger: HTMLElement, event: DocumentEventMap[K]) => void,
): () => void {
  const onEvent = (event: DocumentEventMap[K]): void => {
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const trigger = target.closest<HTMLElement>(selector);
    if (trigger && root.documentElement.contains(trigger)) listener(trigger, event);
  };
  root.addEventListener(type, onEvent);
  return () => root.removeEventListener(type, onEvent);
}

/** The handler registered for the action named in `attribute`, if there is one. */
export function actionHandler<H>(
  trigger: Element,
  attribute: string,
  handlers: Readonly<Record<string, H>>,
): H | undefined {
  const action = trigger.getAttribute(attribute);
  if (!action || !Object.prototype.hasOwnProperty.call(handlers, action)) return undefined;
  const handler = handlers[action];
  return typeof handler === 'function' ? handler : undefined;
}

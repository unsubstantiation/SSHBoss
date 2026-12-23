/** Typed delegated input actions for controls in the shared HTML page. */

import { actionHandler, delegateEvent } from './delegated-events.js';

export type InputActionTarget = HTMLInputElement | HTMLTextAreaElement;
export type InputActionHandler = (target: InputActionTarget) => void;

export function bindInputActionEvents(
  root: Document,
  handlers: Readonly<Record<string, InputActionHandler>>,
): () => void {
  return delegateEvent(root, 'input', '[data-input-action]', (target) => {
    if (!['INPUT', 'TEXTAREA'].includes(target.tagName)) return;
    actionHandler(target, 'data-input-action', handlers)?.(target as InputActionTarget);
  });
}

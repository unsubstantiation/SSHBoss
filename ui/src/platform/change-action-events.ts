/** Typed delegated change actions for form controls in the shared HTML page. */

import { actionHandler, delegateEvent } from './delegated-events.js';

export type ChangeActionTarget = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
export type ChangeActionHandler = (target: ChangeActionTarget, event: Event) => void;

export function bindChangeActionEvents(
  root: Document,
  handlers: Readonly<Record<string, ChangeActionHandler>>,
): () => void {
  return delegateEvent(root, 'change', '[data-change-action]', (target, event) => {
    if (!['INPUT', 'SELECT', 'TEXTAREA'].includes(target.tagName)) return;
    actionHandler(target, 'data-change-action', handlers)?.(target as ChangeActionTarget, event);
  });
}

import { actionHandler, delegateEvent } from './delegated-events.js';

export type MenuItemActionHandler = (trigger: HTMLElement, event: MouseEvent) => void;

/** Delegate menu-item actions while keeping page commands out of event attributes. */
export function bindMenuItemActions(
  root: Document,
  handlers: Readonly<Record<string, MenuItemActionHandler>>,
): () => void {
  return delegateEvent(root, 'click', '[data-menu-action]', (trigger, event) => {
    actionHandler(trigger, 'data-menu-action', handlers)?.(trigger, event);
  });
}

/** Bind the menu-strip toggles without inline event attributes. */
export function bindMenuToggleActions(
  root: Document,
  toggle: (menuId: string, trigger: HTMLElement) => void,
): () => void {
  return delegateEvent(root, 'click', '[data-toggle-menu]', trigger => {
    const menuId = trigger.dataset.toggleMenu;
    if (menuId) toggle(menuId, trigger);
  });
}

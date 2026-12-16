/** Bind the menu-strip toggles without inline event attributes. */
export type MenuItemActionHandler = (trigger: HTMLElement, event: MouseEvent) => void;

/** Delegate menu-item actions while keeping page commands out of event attributes. */
export function bindMenuItemActions(
  root: Document,
  handlers: Readonly<Record<string, MenuItemActionHandler>>,
): () => void {
  const onClick = (event: MouseEvent): void => {
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const trigger = target.closest<HTMLElement>('[data-menu-action]');
    if (!trigger || !root.documentElement.contains(trigger)) return;
    const action = trigger.getAttribute('data-menu-action');
    if (!action || !Object.prototype.hasOwnProperty.call(handlers, action)) return;
    const handler = handlers[action];
    if (typeof handler !== 'function') return;
    handler(trigger, event);
  };

  root.addEventListener('click', onClick);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('click', onClick);
  };
}

export function bindMenuToggleActions(
  root: Document,
  toggle: (menuId: string, trigger: HTMLElement) => void,
): () => void {
  const onClick = (event: Event): void => {
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const trigger = target.closest<HTMLElement>('[data-toggle-menu]');
    if (!trigger || !root.documentElement.contains(trigger)) return;
    const menuId = trigger.dataset.toggleMenu;
    if (menuId) toggle(menuId, trigger);
  };

  root.addEventListener('click', onClick);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('click', onClick);
  };
}

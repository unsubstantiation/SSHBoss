export interface CommanderEnterActions {
  localPath(): void;
  remotePath(): void;
  quickConnect(): void;
}

/** Route Commander Enter-key actions without inline event attributes. */
export function bindCommanderEnterActions(
  root: Document,
  actions: CommanderEnterActions,
): () => void {
  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.key !== 'Enter') return;
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const trigger = target.closest<HTMLElement>('[data-enter-action]');
    if (!trigger || !root.documentElement.contains(trigger)) return;

    switch (trigger.dataset.enterAction) {
      case 'local-path':
        actions.localPath();
        break;
      case 'remote-path':
        actions.remotePath();
        break;
      case 'quick-connect':
        event.preventDefault();
        actions.quickConnect();
        break;
    }
  };

  root.addEventListener('keydown', onKeyDown);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('keydown', onKeyDown);
  };
}

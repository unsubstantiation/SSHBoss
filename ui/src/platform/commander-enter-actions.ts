import { delegateEvent } from './delegated-events.js';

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
  return delegateEvent(root, 'keydown', '[data-enter-action]', (trigger, event) => {
    if (event.key !== 'Enter') return;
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
  });
}

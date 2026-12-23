import { delegateEvent } from './delegated-events.js';

/** Bind modal-close buttons without executable event attributes. */
export function bindModalCloseActions(
  root: Document,
  close: (modalId: string) => void,
): () => void {
  return delegateEvent(root, 'click', '[data-close-modal]', trigger => {
    const modalId = trigger.dataset.closeModal;
    if (modalId) close(modalId);
  });
}

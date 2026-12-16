/** Bind modal-close buttons without executable event attributes. */
export function bindModalCloseActions(
  root: Document,
  close: (modalId: string) => void,
): () => void {
  const onClick = (event: Event): void => {
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const trigger = target.closest<HTMLElement>('[data-close-modal]');
    if (!trigger || !root.documentElement.contains(trigger)) return;
    const modalId = trigger.dataset.closeModal;
    if (modalId) close(modalId);
  };

  root.addEventListener('click', onClick);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('click', onClick);
  };
}

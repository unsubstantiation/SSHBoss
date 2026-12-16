export type PaneSortSide = 'local' | 'remote';
export type PaneSortColumn = 'name' | 'size' | 'mtime' | 'rights';

const SORT_COLUMNS: readonly PaneSortColumn[] = ['name', 'size', 'mtime', 'rights'];

function sortTarget(root: Document, target: EventTarget | null): {
  side: PaneSortSide;
  column: PaneSortColumn;
} | null {
  const element = target as Element | null;
  if (!element || typeof element.closest !== 'function') return null;
  const trigger = element.closest<HTMLElement>('[data-sort-side][data-sort-col]');
  if (!trigger || !root.documentElement.contains(trigger)) return null;

  const side = trigger.dataset.sortSide;
  const column = trigger.dataset.sortCol;
  if ((side !== 'local' && side !== 'remote') || !SORT_COLUMNS.includes(column as PaneSortColumn)) return null;
  return {side, column: column as PaneSortColumn};
}

/** Delegate sortable pane header mouse and keyboard actions. */
export function bindPaneSortEvents(
  root: Document,
  sort: (side: PaneSortSide, column: PaneSortColumn) => void,
): () => void {
  const onClick = (event: Event): void => {
    const target = sortTarget(root, event.target);
    if (target) sort(target.side, target.column);
  };
  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    const target = sortTarget(root, event.target);
    if (!target) return;
    event.preventDefault();
    sort(target.side, target.column);
  };

  root.addEventListener('click', onClick);
  root.addEventListener('keydown', onKeyDown);
  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    root.removeEventListener('click', onClick);
    root.removeEventListener('keydown', onKeyDown);
  };
}

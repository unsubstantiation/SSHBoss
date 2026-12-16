import type { DropPane } from './drop-target.js';

export interface PaneDropEventHandlers {
  dragOver(side: DropPane, event: DragEvent): void;
  dragLeave(side: DropPane, event: DragEvent): void;
  drop(side: DropPane, event: DragEvent): void | Promise<void>;
  contextMenu(side: DropPane, event: MouseEvent): void;
}

/**
 * Bind the two Commander panes' browser drag/drop and file-context-menu events
 * with listeners instead of inline HTML attributes. The caller owns the
 * behavior; this module owns consistent wiring and detachable cleanup.
 */
export function bindPaneDropEvents(
  root: ParentNode,
  handlers: PaneDropEventHandlers,
): () => void {
  const remove: Array<() => void> = [];
  for (const side of ['local', 'remote'] as const) {
    const pane = root.querySelector<HTMLElement>(`.pane[data-shell-pane="${side}"]`);
    if (!pane) continue;
    const dragListeners: Array<[string, (event: DragEvent) => void]> = [
      ['dragover', event => handlers.dragOver(side, event)],
      ['dragleave', event => handlers.dragLeave(side, event)],
      ['drop', event => { void handlers.drop(side, event); }],
    ];
    for (const [type, listener] of dragListeners) {
      pane.addEventListener(type, listener as EventListener);
      remove.push(() => pane.removeEventListener(type, listener as EventListener));
    }

    const container = pane.querySelector<HTMLElement>('.file-table-container');
    if (container) {
      const listener: EventListener = event => handlers.contextMenu(side, event as MouseEvent);
      container.addEventListener('contextmenu', listener);
      remove.push(() => container.removeEventListener('contextmenu', listener));
    }
  }

  let bound = true;
  return () => {
    if (!bound) return;
    bound = false;
    for (const unbind of remove) unbind();
  };
}

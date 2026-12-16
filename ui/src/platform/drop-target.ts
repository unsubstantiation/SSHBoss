export type DropPane = 'local' | 'remote';

export interface DropPointerPosition {
  clientX: number;
  clientY: number;
}

/**
 * Resolve the pane for a native operating-system drop. An explicit side from
 * the shell takes precedence; otherwise its physical-pixel position is scaled
 * to the WebView's CSS pixels and hit-tested. Drops outside either pane fall
 * back to the last focused pane, matching pointer-based page interactions.
 */
export function resolveNativeDropSide(
  payload: unknown,
  focusedPane: unknown,
  devicePixelRatio: number,
  paneAt: (position: DropPointerPosition) => DropPane | null,
): DropPane {
  const record = payload && typeof payload === 'object' && !Array.isArray(payload)
    ? payload as Record<string, unknown>
    : null;
  if (record?.side === 'local' || record?.side === 'remote') {
    return record.side;
  }

  const position = record?.position;
  if (position && typeof position === 'object' && !Array.isArray(position)) {
    const { x, y } = position as { x?: unknown; y?: unknown };
    if (typeof x === 'number' && Number.isFinite(x) &&
        typeof y === 'number' && Number.isFinite(y)) {
      const scale = Number.isFinite(devicePixelRatio) && devicePixelRatio > 0
        ? devicePixelRatio
        : 1;
      const hit = paneAt({ clientX: x / scale, clientY: y / scale });
      if (hit === 'local' || hit === 'remote') return hit;
    }
  }

  return focusedPane === 'local' ? 'local' : 'remote';
}

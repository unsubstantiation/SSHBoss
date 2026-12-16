import type { TransportClient } from '../transport/client.js';
import type { DropApprovalOutcome } from './drop-approvals.js';
import { applyDropApprovals } from './drop-approvals.js';
import { dropPaths, normalizeDropPayload } from './drops.js';
import type { TranslateFn } from './messages.js';
import type { DropPane, DropPointerPosition } from './drop-target.js';
import { resolveNativeDropSide } from './drop-target.js';

export interface NativeDropState {
  focusPane: unknown;
  local: { path: string };
  remote: { path: string };
}

export interface NativeDropTab {
  connected?: boolean;
  is_local?: boolean;
}

export type PluralTranslateFn = (
  singular: string,
  plural: string,
  count: number,
  values?: Record<string, unknown>,
) => string;

export interface NativeDropControllerOptions {
  transport(): TransportClient | null | undefined;
  state(): NativeDropState;
  activeTab(): NativeDropTab | null | undefined;
  tabId(): number | null;
  devicePixelRatio(): number;
  paneAt(position: DropPointerPosition): DropPane | null;
  autoOverwrite(): boolean;
  confirm(message: string): boolean;
  t: TranslateFn;
  tn: PluralTranslateFn;
  toast(message: string, isError?: boolean): void;
  switchToQueue(): void;
  refreshQueue(): void;
  refreshPanes(side: DropPane): Promise<void>;
}

export interface NativeDropController {
  readonly busy: boolean;
  handle(payload: unknown): Promise<void>;
}

/**
 * Shared workflow for a native path drop. The page injects current application
 * state and UI effects; normalization, pane routing, transport request,
 * approvals, result reporting, and concurrency guarding live here.
 */
export function createNativeDropController(
  options: NativeDropControllerOptions,
): NativeDropController {
  let busy = false;

  const handle = async (payload: unknown): Promise<void> => {
    if (busy) return;
    const transport = options.transport();
    if (!transport || typeof transport.post !== 'function') return;
    const items = normalizeDropPayload(payload);
    if (!items.length) return;

    const state = options.state();
    const side = resolveNativeDropSide(
      payload,
      state.focusPane,
      options.devicePixelRatio(),
      options.paneAt,
    );
    const tab = options.activeTab();
    if (side === 'remote' && (!tab || !tab.connected)) {
      options.toast(options.t('Not connected.'), true);
      return;
    }

    const localTarget = side === 'local' || !!(tab && tab.is_local);
    busy = true;
    try {
      const target = {
        target: localTarget ? 'local' as const : 'remote' as const,
        directory: side === 'local' ? state.local.path : state.remote.path,
        tab: options.tabId(),
      };
      const outcome: DropApprovalOutcome = await applyDropApprovals(
        approvals => dropPaths(transport, items, { ...target, approvals }),
        {
          autoOverwrite: options.autoOverwrite(),
          confirm: options.confirm,
          t: options.t,
        },
      );
      if (outcome.cancelled) {
        options.toast(options.t('The drop was cancelled.'));
        return;
      }
      if (outcome.result.pending_conflict_operation) {
        options.toast(options.t('Waiting for overwrite decision in the queue.'));
        options.switchToQueue();
        options.refreshQueue();
        return;
      }
      if (outcome.queued) {
        options.toast(localTarget
          ? options.tn(
            'Saved {count} desktop item to local directory.',
            'Saved {count} desktop items to local directory.',
            outcome.queued,
          )
          : options.tn(
            'Queued {count} desktop item for upload.',
            'Queued {count} desktop items for upload.',
            outcome.queued,
          ));
      }
      if (outcome.failed.length) {
        options.toast(options.tn(
          '{count} desktop item refused: {reason}',
          '{count} desktop items refused: {reason}',
          outcome.failed.length,
          { reason: outcome.failed[0]?.error ?? '' },
        ), true);
      }
      await options.refreshPanes(side);
      if (!localTarget) options.refreshQueue();
    } finally {
      busy = false;
    }
  };

  return {
    get busy(): boolean { return busy; },
    handle,
  };
}

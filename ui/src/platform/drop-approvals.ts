import type { DropOutcome, DropResult } from './drops.js';
import type { TranslateFn } from './messages.js';
import {
  sendAcceptingRisks,
  type TransferRiskFlag,
} from './transfer-risks.js';

export interface DropApprovalOutcome extends DropOutcome {
  cancelled?: boolean;
}

export interface DropApprovalOptions {
  /** Skip the ordinary overwrite question when the saved preference allows it. */
  autoOverwrite?: boolean;
  /** The page's confirmation dialog; injected to keep this module host-neutral. */
  confirm(message: string): boolean;
  /** The shared GUI translator. */
  t: TranslateFn;
}

export type DropApprovalSender = (
  approvals: Record<string, unknown>,
) => Promise<DropOutcome>;

const DROP_RISKS: TransferRiskFlag[] = [
  'saf_publication_risk',
  'ftp_rename_risk',
  'best_effort_resume_risk',
  'directory_copy_risk',
  'directory_move_risk',
  'cross_server_dir_move_risk',
];

/**
 * The one destination-conflict loop for pane transfers and browser/native
 * drops. Risk prompts run first, then directory merges and file overwrites;
 * each retry carries the previous approvals and the response's conflict
 * versions. A queued conflict is left for the queue panel to resolve.
 */
export async function applyDropApprovals(
  send: DropApprovalSender,
  options: DropApprovalOptions,
): Promise<DropApprovalOutcome> {
  let approvals: Record<string, unknown> = {};
  let outcome: DropApprovalOutcome | undefined;
  let result: DropResult = {};

  const run = async (extra: Record<string, unknown> = {}): Promise<DropApprovalOutcome> => {
    approvals = Object.assign({}, approvals, extra);
    outcome = await send(approvals);
    result = outcome.result || {};
    return outcome;
  };
  const lastOutcome = (): DropApprovalOutcome => {
    if (!outcome) throw new Error('Drop approval flow did not send a request.');
    return outcome;
  };

  const riskRun = await sendAcceptingRisks<DropResult, DropResult>(
    async extra => {
      await run(extra);
      return result;
    },
    {
      risks: [...DROP_RISKS],
      confirm: options.confirm,
      t: options.t,
      // A retained conflict is answered in the queue panel, not by a prompt:
      // prepared jobs stay server-side until the queue decides them.
      stopWhen: seen => Boolean(seen.pending_conflict_operation),
    },
  );
  if (riskRun.cancelled) return Object.assign(lastOutcome(), { cancelled: true });
  if (riskRun.stopped) return lastOutcome();

  if (Array.isArray(result.directory_conflicts) && result.directory_conflicts.length) {
    const names = result.directory_conflicts;
    const message = options.t(
      'The destination already contains these directories: {names}.\n\nMerge them? Observed file conflicts stop the transfer.',
      { names: names.join(', ') },
    );
    if (!options.confirm(message)) return Object.assign(lastOutcome(), { cancelled: true });
    await run({ merge_directories: names });
    if (result.pending_conflict_operation) return lastOutcome();
  }

  if (Array.isArray(result.conflicts) && result.conflicts.length) {
    // Auto-overwrite is only a preference, not permission to accept FTP's
    // concurrent-rename risk, which can overwrite an unseen destination file.
    const overwrite = (options.autoOverwrite && !approvals.accept_ftp_rename_risk) ||
      options.confirm(options.t(
        'The destination already contains: {names}.\n\nOverwrite those entries?',
        { names: result.conflicts.join(', ') },
      ));
    if (!overwrite) return Object.assign(lastOutcome(), { cancelled: true });
    await run({
      overwrite: 'overwrite',
      conflict_versions: result.conflict_versions || {},
    });
    if (result.pending_conflict_operation) return lastOutcome();
  }

  const completed = lastOutcome();
  completed.result = result;
  return completed;
}

export type DropApiPost = (
  endpoint: string,
  payload: Record<string, unknown>,
) => Promise<DropResult | null | undefined>;

/**
 * Adapt a normal queue endpoint to the shared drop/transfer approval loop.
 * The page injects its API transport, confirmation UI, and translator; this
 * helper owns request retries and the single-result view the pane workflow
 * expects.
 */
export async function queueWithOverwriteDecision(
  apiPost: DropApiPost,
  endpoint: string,
  payload: Record<string, unknown>,
  options: DropApprovalOptions,
): Promise<DropResult> {
  const outcome = await applyDropApprovals(async approvals => {
    const request = Object.assign({}, payload, approvals);
    const result = await apiPost(endpoint, request);
    return {
      queued: result?.success ? 1 : 0,
      failed: result?.success ? [] : [{ path: '', error: result?.error ?? '' }],
      result: result ?? {},
      payload: request,
      endpoint,
    };
  }, options);
  return outcome.result;
}

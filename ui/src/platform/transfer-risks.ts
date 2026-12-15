/**
 * Transfer risk confirmations and approvals, in one place.
 *
 * The backend answers a risky request with a flag (`saf_publication_risk`,
 * `ftp_rename_risk`, ...) instead of doing it quietly; the client must ask,
 * record the approval as `accept_<flag>` and repeat the same request. The
 * page's drop/transfer loop used to hold the only description of these rules
 * and its comment asked for no second copy to grow - the synchronization,
 * S3 version download, keep-up-to-date and remote transfer dialogs each grew
 * one anyway, and their `directory_copy_risk` prompts had already diverged
 * into two catalogued strings. The flag vocabulary, the prompt strings and
 * the confirm-and-retry loop live here; callers pass which flags their
 * endpoint raises, in the order the risks must be accepted.
 */

import type { TranslateFn } from './messages.js';

/** Every risk flag a client can be asked to accept. */
export type TransferRiskFlag =
  | 'saf_publication_risk'
  | 'ftp_rename_risk'
  | 'best_effort_resume_risk'
  | 'directory_copy_risk'
  | 'staged_publish_risk'
  | 'sftp_copy_risk'
  | 'cross_move_risk'
  | 'directory_move_risk';

/** Risk flags as they appear on a reply. */
export interface TransferRiskFlags {
  saf_publication_risk?: boolean;
  ftp_rename_risk?: boolean;
  best_effort_resume_risk?: boolean;
  directory_copy_risk?: boolean;
  staged_publish_risk?: boolean;
  sftp_copy_risk?: boolean;
  cross_move_risk?: boolean;
  directory_move_risk?: boolean;
}

/** The approvals a retry carries: `accept_<flag>` per accepted risk. */
export type TransferRiskApprovals = Partial<Record<`accept_${TransferRiskFlag}`, boolean>>;

/**
 * The question asked before one risk is accepted. The literals are GUI
 * catalog keys; keep them as literal arguments of t() calls so the
 * translation coverage check keeps them catalogued.
 */
export function transferRiskMessage(t: TranslateFn, risk: TransferRiskFlag): string {
  switch (risk) {
    case 'saf_publication_risk':
      return t('Android granted folders cannot guarantee no-overwrite during concurrent changes. Another file may be overwritten, and interruption may leave a partial document. Continue?');
    case 'ftp_rename_risk':
      return t("FTP/FTPS cannot guarantee that the destination stays unchanged. Another client's file could be overwritten when the temporary upload is renamed, even if no overwrite was approved. Interruptions may leave a temporary file and require reconnecting. Continue?");
    case 'best_effort_resume_risk':
      return t('FTP/SFTP cannot lock the source while resuming. Concurrent changes to the remote file or local partial can produce a corrupt download even if size and modification time match. Resume on a best-effort basis?');
    case 'directory_copy_risk':
      // The backend raises this only for WebDAV-family sources, on both the
      // transfer and the server-to-server endpoints, so one WebDAV-worded
      // prompt serves both. (The remote transfer dialog used to ask a
      // second, protocol-less variant of the same question.)
      return t('WebDAV directory copies are not snapshots: concurrent changes can affect the copied tree or redirect writes. Interruptions may leave a partial destination. Continue?');
    case 'staged_publish_risk':
      return t("Publishing over SFTP, SCP, SSH or FTP replaces existing files through the server's staged mode; another file may be overwritten. Continue?");
    case 'sftp_copy_risk':
      return t('SFTP copies cannot pin the source. Concurrent changes or path substitutions may affect what is copied. Directory copies are not transactional and a partial remote tree may remain. Continue?');
    case 'cross_move_risk':
      return t('Cross-server moves are not transactional. An interruption can leave a duplicate or partial destination, and source deletion may be unconfirmed. Destination changes are not locked. Continue?');
    case 'directory_move_risk':
      return t("The server's directory ETag may not cover all children. Files added or changed concurrently may be moved too. Continue?");
  }
}

export interface SendAcceptingRisksOptions<Reply, Result extends TransferRiskFlags> {
  /**
   * The flags this endpoint raises, in the order the risks must be accepted.
   * A retry may reveal the next flag, so each is checked against the latest
   * result and asked at most once.
   */
  risks: TransferRiskFlag[];
  /** The `window.confirm`-shaped decision prompt. */
  confirm: (message: string) => boolean;
  t: TranslateFn;
  /** Where the flags live on a reply; defaults to the reply itself. */
  pick?: (reply: Reply) => Result;
  /**
   * Hand control back as soon as this says so - the page stops when the
   * backend defers the decision to the queue (`pending_conflict_operation`),
   * because a queued job answers its own conflicts there.
   */
  stopWhen?: (result: Result, reply: Reply) => boolean;
}

export interface SendAcceptingRisksOutcome<Reply, Result> {
  /** The last reply `send` returned. */
  reply: Reply;
  /** The last result that was inspected for risk flags. */
  result: Result;
  /** The person refused a risk; no further request was sent. */
  cancelled: boolean;
  /** `stopWhen` took over; no further risks were considered. */
  stopped: boolean;
}

/**
 * Send one request, then - for each risk the result raises, in order - ask
 * and repeat the same request with one more `accept_<flag>` approval. Every
 * retry carries all approvals accepted so far. Refusal stops the loop and
 * reports `cancelled` without another request.
 */
export async function sendAcceptingRisks<Reply, Result extends TransferRiskFlags = Reply & TransferRiskFlags>(
  send: (approvals: TransferRiskApprovals) => Promise<Reply>,
  options: SendAcceptingRisksOptions<Reply, Result>,
): Promise<SendAcceptingRisksOutcome<Reply, Result>> {
  const pick = options.pick ?? ((reply: Reply): Result => reply as unknown as Result);
  const approvals: TransferRiskApprovals = {};
  let reply = await send({ ...approvals });
  let result = pick(reply);
  const finish = (cancelled: boolean, stopped: boolean): SendAcceptingRisksOutcome<Reply, Result> =>
    ({ reply, result, cancelled, stopped });
  if (result && options.stopWhen?.(result, reply)) return finish(false, true);
  for (const risk of options.risks) {
    if (!result || !result[risk]) continue;
    if (!options.confirm(transferRiskMessage(options.t, risk))) return finish(true, false);
    approvals[`accept_${risk}`] = true;
    reply = await send({ ...approvals });
    result = pick(reply);
    if (result && options.stopWhen?.(result, reply)) return finish(false, true);
  }
  return finish(false, false);
}

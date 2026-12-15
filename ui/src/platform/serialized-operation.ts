export interface SerializedQueueState {
  chain: Promise<void>;
  pending: number;
}

export interface SerializedQueueOptions {
  limit: number;
  closedMessage: string;
  limitMessage: string;
  isClosed(): boolean;
  onError(error: unknown): void;
}

/**
 * Runs operations strictly in submission order behind a shared promise chain.
 * The queue owns only scheduling state; callers keep their own close/error
 * policy through the supplied callbacks.
 */
export function enqueueSerializedOperation(
  state: SerializedQueueState,
  operation: () => Promise<void>,
  options: SerializedQueueOptions,
): Promise<void> {
  if (options.isClosed()) {
    return Promise.reject(new Error(options.closedMessage));
  }
  if (state.pending >= options.limit) {
    const error = new Error(options.limitMessage);
    options.onError(error);
    return Promise.reject(error);
  }
  state.pending++;
  const next = state.chain.then(async () => {
    if (options.isClosed()) throw new Error(options.closedMessage);
    await operation();
  }).catch(error => {
    if (!options.isClosed()) options.onError(error);
    throw error;
  }).finally(() => { state.pending--; });
  state.chain = next.catch(() => {});
  return next;
}

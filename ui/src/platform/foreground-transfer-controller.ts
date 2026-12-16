/**
 * Owns the foreground-service policy shared by Android's transfer queue and
 * embedded terminal. The native bridge is injected so this policy stays
 * testable and only the host adapter decides whether the capability exists.
 */

export interface ForegroundServiceBridge {
  readonly available: boolean;
  readonly isRunning: boolean;
  start(title: string, ongoing?: number): Promise<unknown>;
  update(done: number, total: number): Promise<unknown>;
  stop(): Promise<unknown>;
}

export interface ForegroundTransferTask {
  status?: string | null;
  bytes_done?: number | null;
  bytes_total?: number | null;
}

export type ForegroundTerminalKind = 'terminal' | 'mosh' | null;

type ForegroundMode = 'none' | 'transfers' | 'terminal';

export interface ForegroundTransferControllerOptions {
  getBridge: () => ForegroundServiceBridge | null;
  transferTitle: (count: number) => string;
  terminalTitle: (kind: Exclude<ForegroundTerminalKind, null>) => string;
  tunnelKeepaliveRunning: () => boolean;
}

/** Synchronizes Android's ongoing notification with work that must stay alive. */
export class ForegroundTransferController {
  private mode: ForegroundMode = 'none';

  public constructor(private readonly options: ForegroundTransferControllerOptions) {}

  public sync(
    tasks: readonly (ForegroundTransferTask | null | undefined)[],
    terminal: ForegroundTerminalKind = null,
  ): void {
    const bridge = this.options.getBridge();
    if (!bridge || !bridge.available) return;

    const active = tasks.filter((task): task is ForegroundTransferTask =>
      !!task && (task.status === 'Running' || task.status === 'Queued'));
    if (active.length > 0) {
      const running = active.find(task => task.status === 'Running') || active[0];
      if (!running) return;
      if (!bridge.isRunning || this.mode !== 'transfers') {
        this.mode = 'transfers';
        void bridge.start(this.options.transferTitle(active.length), active.length);
      }
      const done = running.bytes_done || 0;
      const total = running.bytes_total || 0;
      if (total > 0) void bridge.update(done, total);
      return;
    }

    if (terminal) {
      if (!bridge.isRunning || this.mode !== 'terminal') {
        this.mode = 'terminal';
        void bridge.start(this.options.terminalTitle(terminal), 1);
      }
      return;
    }

    this.mode = 'none';
    // An Android SSH desktop tunnel may still need the process while no
    // foreground queue task or embedded terminal is visible.
    if (bridge.isRunning && !this.options.tunnelKeepaliveRunning()) {
      void bridge.stop();
    }
  }
}

/**
 * Typed Commander page bridge for the bundled WebView (`SSHBossCore`).
 *
 * Replaces the retired untyped JavaScript `NATIVE_SHIM` string literal in
 * `crates/sshboss-xtask/src/ui_build.rs` so all frontend glue is compiled and
 * typechecked by TypeScript in `ui/src/`.
 */

import { SSHBossKeySession } from '../components/key-session.js';
import { createTransport, readTauriWindowLabel, type TransportClient } from '../transport/index.js';
import type { LocalRootEntry } from '../types/api.js';
import { requestSafTree } from './native.js';
import { LocalRootSwitcher, type LocalRootSwitcherOptions } from './roots.js';
import { mountAppShell } from './shell.js';
import { TerminalWindow, type TerminalWindowOptions } from './terminal-window.js';

export function localRootSwitcher(options: LocalRootSwitcherOptions): LocalRootSwitcher {
  return new LocalRootSwitcher(options);
}

export function requestAndroidFolder(): Promise<LocalRootEntry | null> {
  return requestSafTree();
}

export function terminalWindowLabel(host?: unknown): string | null {
  return readTauriWindowLabel(
    host ?? (typeof window !== 'undefined' ? window : globalThis),
  );
}

export function terminalWindow(options: TerminalWindowOptions): TerminalWindow {
  return new TerminalWindow(options);
}

export interface PageBridgeMethods {
  localRootSwitcher: typeof localRootSwitcher;
  requestAndroidFolder: typeof requestAndroidFolder;
  mountAppShell: typeof mountAppShell;
  terminalWindowLabel: typeof terminalWindowLabel;
  terminalWindow: typeof terminalWindow;
}

export interface SSHBossWindowGlobals {
  SSHBossCore?: unknown;
  SSHBossTransport?: TransportClient | null;
  SSHBossKeySession?: typeof SSHBossKeySession;
}

export function installWindowGlobals<T extends Record<string, unknown>>(
  host: unknown = globalThis,
  core?: T,
): (T & PageBridgeMethods) | PageBridgeMethods {
  const mutableCore = Object.assign({}, core ?? ({} as T), {
    localRootSwitcher,
    requestAndroidFolder,
    mountAppShell,
    terminalWindowLabel,
    terminalWindow,
  });
  if (host && typeof host === 'object') {
    const win = host as SSHBossWindowGlobals;
    win.SSHBossCore = mutableCore;
    win.SSHBossTransport = createTransport({ host });
    win.SSHBossKeySession = SSHBossKeySession;
  }
  return mutableCore;
}

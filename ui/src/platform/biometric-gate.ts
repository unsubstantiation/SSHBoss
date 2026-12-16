import {
  disableBiometrics,
  unlockWithBiometrics,
  type NativeInvokerOption,
} from './native.js';

export interface BiometricGateButtons {
  unlock: HTMLButtonElement;
  disable: HTMLButtonElement;
}

export interface BiometricGateCallbacks {
  setBusy(busy: boolean): void;
  clearError(): void;
  unlocked(): void;
  unlockFailed(): void;
  disabled(): void;
  disableFailed(): void;
}

/**
 * Bind the vault gate's native biometric actions without putting platform
 * commands or their click-handler lifecycle in the shared HTML page.
 *
 * Callbacks leave password-gate state and messaging to the page controller;
 * this binder owns only the native action, busy/error sequencing, and button
 * event listeners. A prior binding is removed before attaching the current
 * callbacks so re-entering the gate after a retry never runs stale work.
 */
const biometricButtonBindings = new WeakMap<HTMLButtonElement, EventListener>();

export function bindBiometricGateButtons(
  buttons: BiometricGateButtons,
  callbacks: BiometricGateCallbacks,
  native: NativeInvokerOption = {},
): void {
  const bindButton = (button: HTMLButtonElement, handler: EventListener): void => {
    const previous = biometricButtonBindings.get(button);
    if (previous) button.removeEventListener('click', previous);
    biometricButtonBindings.set(button, handler);
    button.addEventListener('click', handler);
  };

  bindButton(buttons.unlock, async event => {
    (event as Event).preventDefault();
    callbacks.setBusy(true);
    callbacks.clearError();
    try {
      const result = await unlockWithBiometrics(native);
      if (result?.success) callbacks.unlocked();
      else callbacks.unlockFailed();
    } catch {
      callbacks.unlockFailed();
    } finally {
      callbacks.setBusy(false);
    }
  });

  bindButton(buttons.disable, async event => {
    (event as Event).preventDefault();
    callbacks.setBusy(true);
    callbacks.clearError();
    try {
      await disableBiometrics(native);
      callbacks.disabled();
    } catch {
      callbacks.disableFailed();
    } finally {
      callbacks.setBusy(false);
    }
  });
}

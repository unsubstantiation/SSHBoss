/* Smoke and integration test runner for the SSHBoss Commander web client:
 * boots the packaged page in jsdom with a stubbed native backend and runs
 * each domain test suite in sequence.
 *
 * Usage: node --test tests/ClientTest.test.ts
 */
import assert from 'node:assert/strict';
import test from 'node:test';
import { createClientHarness } from './client/harness.ts';
import commanderBootAndDialogs from './client/commander_boot_and_dialogs.ts';
import dragDropVaultAndPrefs from './client/drag_drop_vault_and_prefs.ts';
import resilienceSafAndMonitor from './client/resilience_saf_and_monitor.ts';
import terminalAndInstallers from './client/terminal_and_installers.ts';
import protocolsEncodingsAndLocalOps from './client/protocols_encodings_and_local_ops.ts';
import workflowsAndVaultInstall from './client/workflows_and_vault_install.ts';

const suites = [
  commanderBootAndDialogs,
  dragDropVaultAndPrefs,
  resilienceSafAndMonitor,
  terminalAndInstallers,
  protocolsEncodingsAndLocalOps,
  workflowsAndVaultInstall,
];

test('Commander client smoke and integration suites', async () => {
  const ctx = createClientHarness();
  try {
    for (const runSuite of suites) {
      await runSuite(ctx);
    }
    ctx.check('no script errors', ctx.errors.length === 0, ctx.errors.join(' | '));
    assert.equal(ctx.failures.length, 0, ctx.failures.join('\n'));
  } finally {
    ctx.window.close();
  }
});

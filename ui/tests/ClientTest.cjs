/* Smoke and integration test runner for the SSHBoss Commander web client:
 * boots the packaged page in jsdom with a stubbed native backend and runs
 * each domain test suite in sequence.
 *
 * Usage: node ClientTest.cjs [path/to/index.html]
 */
'use strict';

const { createClientHarness } = require('./client/harness.cjs');
const suites = [
  require('./client/commander_boot_and_dialogs.cjs'),
  require('./client/drag_drop_vault_and_prefs.cjs'),
  require('./client/resilience_saf_and_monitor.cjs'),
  require('./client/terminal_and_installers.cjs'),
  require('./client/protocols_encodings_and_local_ops.cjs'),
  require('./client/workflows_and_vault_install.cjs'),
];

(async () => {
  const ctx = createClientHarness(process.argv[2]);
  for (const runSuite of suites) {
    await runSuite(ctx);
  }
  ctx.check('no script errors', ctx.errors.length === 0, ctx.errors.join(' | '));
  ctx.window.close();
})();

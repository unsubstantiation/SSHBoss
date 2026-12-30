import { TextEncoder } from 'node:util';
import type { ClientHarness, InvokeArgs, JsonBody, StubCall, StubRequest } from './harness.ts';
import { fakeContext } from '../support/page.ts';
import type { PageWindow } from '../support/page.ts';

export default async function runSuite(ctx: ClientHarness) {
  const {
    JSDOM, html, themeCss, iconSvg,
    LOCAL_ENTRIES, REMOTE_ENTRIES, responses,
    customCommandsBody, preferencesBody, cleanupBody, propertiesBody,
    commanderLogicBody, vaultBackupBody,
    calls, confirmMessages,
    mockState, window,
    check, text, errorLog, lastLogLine, value, options,
  } = ctx;
  await new Promise(resolve => setTimeout(resolve, 400));

  // An FTP/SFTP resume risk requires an affirmative, one-request approval.
  {
    const originalConfirm = window.confirm;
    let prompts: string[] = [];
    let requests: JsonBody[] = [];
    const send = async (approval: JsonBody) => {
      requests.push(Object.assign({}, approval));
      return {result: approval.accept_best_effort_resume_risk ? {success: true} : {best_effort_resume_risk: true}};
    };
    window.confirm = (message = '') => { prompts.push(message); return false; };
    const declined = await window.applyDropApprovals(send);
    check('best-effort resume refusal does not retry', declined.cancelled && requests.length === 1 && prompts[0].includes('corrupt'));
    requests = []; prompts = [];
    window.confirm = (message = '') => { prompts.push(message); return true; };
    const accepted = await window.applyDropApprovals(send);
    check('best-effort resume approval is explicit', accepted.result.success && requests.length === 2 && requests[1].accept_best_effort_resume_risk === true);
    window.confirm = originalConfirm;
  }

  // SAF publication is an explicit per-request risk, not an overwrite preference.
  {
    const originalConfirm = window.confirm;
    const requests: JsonBody[] = [];
    const send = async (approval: JsonBody) => {
      requests.push({...approval});
      return {result: approval.accept_saf_publication_risk ? {success: true} : {saf_publication_risk: true}};
    };
    let warning = '';
    window.confirm = (message = '') => { warning = message; return false; };
    const declined = await window.applyDropApprovals(send, {autoOverwrite: true});
    check('SAF risk refusal never retries', declined.cancelled && requests.length === 1 && warning.includes('overwritten'));
    requests.length = 0;
    window.confirm = () => true;
    const accepted = await window.applyDropApprovals(send);
    check('SAF risk approval is explicit', accepted.result.success && requests.length === 2 && requests[1].accept_saf_publication_risk === true);
    window.confirm = originalConfirm;
  }

  // Boot fetched what it needs.
  const doc = window.document;
  const paths = calls.map(call => call.path);
  // Boot the real bundled page as a second native terminal window. Metadata
  // can transiently report the main window; the injected terminal label must
  // still win, and the canvas cannot live under the hidden terminal modal.
  {
    const terminalCalls: JsonBody[] = [];
    /* The window is its own document, so it polls the transfer route rather
     * than sharing the commander's queue state. This fixture is what that poll
     * sees: one running upload to begin with, nothing once the case flips it. */
    let transferRows = [{ status: 'Running', direction: 'upload', label: 'upload.bin',
      percent: 42, bytes_done: 512 * 1024, bytes_total: 1024 * 1024, speed_bps: 256 * 1024 }];
    const terminalPage = new JSDOM(html, {
      url: 'http://localhost:8080/', runScripts: 'dangerously', pretendToBeVisual: true,
      beforeParse(host) {
        host.__SSHBOSS_TERMINAL_LABEL__ = 'terminal-term-separate';
        host.__TAURI_INTERNALS__ = {
          metadata: { currentWindow: { label: 'main' } },
          invoke: async (_command: string, args: InvokeArgs) => {
            terminalCalls.push(args.envelope);
            if (String(args.envelope.path).startsWith('/api/terminal/text'))
              return { status: 200, payload: { success: true, text: 'history\ncurrent' } };
            if (String(args.envelope.path) === '/api/transfers')
              return { status: 200, payload: { success: true, transfers: transferRows, paused: false } };
            return { status: 200, payload: { success: true, alive: true } };
          }
        };
        host.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
          font: '', fillStyle: '', textBaseline: '', setTransform() {}, fillRect() {}, fillText() {},
          measureText: (value: string) => ({ width: String(value).length * 9 })
        }));
        /* Every WebView has TextEncoder and the terminal encodes its shell
         * input with it; jsdom does not, so the window would be one no real
         * host is. */
        host.TextEncoder = TextEncoder;
      }
    });
    await new Promise(resolve => setTimeout(resolve, 30));
    const terminalWindow = terminalPage.window as PageWindow;
    const child = terminalWindow.document.getElementById('terminalWindowScreen');
    check('separate terminal canvas is outside all hidden modals',
      !!child && child.parentElement === terminalWindow.document.body && !child.closest('.modal-overlay'));
    check('the injected terminal label survives unrelated window metadata',
      terminalCalls.some(call => call && call.path === '/api/terminal/input' && call.body.terminal === 'term-separate'),
      JSON.stringify(terminalCalls));

    /* A transfer line beside the shell, never in it: the strip is its own
     * element, so a repaint of the emulated screen cannot erase it and it
     * cannot overwrite a cell the remote shell wrote. */
    const transferStrip = terminalWindow.document.querySelector('.terminal-transfer-line');
    check('a running transfer shows one line beside the terminal canvas',
      !!transferStrip && transferStrip.textContent === '↑ upload.bin 42% 512.0 KiB/1.0 MiB 256.0 KiB/s' &&
        transferStrip.style.display !== 'none' &&
        terminalWindow.document.body.classList.contains('terminal-transfer-visible'),
      transferStrip && transferStrip.textContent);
    check('the transfer line is not painted into the terminal screen',
      !!child && !child.contains(transferStrip) && child.previousElementSibling === transferStrip);
    transferRows = [];
    await new Promise(resolve => setTimeout(resolve, 1200));
    check('an idle queue hides the strip and gives the screen its row back',
      transferStrip.style.display === 'none' && transferStrip.textContent === '' &&
        !terminalWindow.document.body.classList.contains('terminal-transfer-visible'),
      `${transferStrip.style.display}|${transferStrip.textContent}`);

    /* The canvas selection is the model's, so the window's own shortcuts have
     * to reach it: Ctrl+Shift+C reads the selection, Ctrl+Shift+V pastes the
     * clipboard, and a plain Ctrl+C with nothing selected stays the shell's
     * interrupt instead of becoming a copy nobody asked for. */
    Object.defineProperty(terminalWindow.navigator, 'clipboard', {
      configurable: true,
      value: { readText: async () => 'pasted text', writeText: async (text: string) => { terminalWindow.copiedTerminalText = text; } }
    });
    const toolbar = terminalWindow.document.querySelector('.terminal-window-toolbar');
    const copyAll = [...toolbar.querySelectorAll('button')].find(button => button.textContent === 'Copy All Text')!;
    const help = [...toolbar.querySelectorAll('button')].find(button => button.textContent === 'Help')!;
    check('terminal toolbar below screen offers copy all and help, not copy selected', !!copyAll && !!help && toolbar.previousElementSibling === child && !toolbar.textContent.includes('Copy Selected Text'));
    const smaller = toolbar.querySelector('button[aria-label="Decrease terminal text size"]');
    const larger = toolbar.querySelector('button[aria-label="Increase terminal text size"]');
    check('desktop terminal offers text size buttons below the screen', !!smaller && !!larger);
    larger.click(); smaller.click();
    await new Promise(resolve => setTimeout(resolve, 30));
    const sizes = terminalCalls.filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.cell_height).map(call => call.body.cell_height);
    check('desktop text size buttons update terminal cell metrics by single 1px steps from 11px default',
      sizes[0] === 15 && sizes.includes(16) && sizes.at(-1) === 15, JSON.stringify(sizes));
    larger.click(); larger.click();
    check('desktop terminal remembers adjusted font size in localStorage',
      terminalWindow.localStorage.getItem('sshboss-terminal-font-size') === '13',
      terminalWindow.localStorage.getItem('sshboss-terminal-font-size'));
    const terminalCanvas = terminalWindow.document.querySelector('#terminalWindowScreen canvas.terminal-canvas');
    check('desktop terminal canvas has tabIndex -1 and retains focus after toolbar clicks',
      !!terminalCanvas && terminalCanvas.tabIndex === -1 &&
      terminalWindow.document.activeElement === terminalCanvas);
    const terminalHelpModal = terminalWindow.document.getElementById('terminalHelpModal');
    help.click();
    const terminalHelpText = terminalHelpModal ? terminalHelpModal.textContent : '';
    check('terminal help opens rich help modal documenting keyboard input, AltGr/Numpad, focus, mouse selection, paste, and scrollback',
      !!terminalHelpModal &&
      terminalHelpModal.classList.contains('open') &&
      terminalHelpText.includes('mouse') &&
      terminalHelpText.includes('Right-click') &&
      terminalHelpText.includes('Ctrl+V') &&
      terminalHelpText.includes('Copy All Text') &&
      terminalHelpText.includes('F1–F12') &&
      terminalHelpText.includes('- and +') &&
      terminalHelpText.includes('AltGr') &&
      terminalHelpText.includes('Numpad'));
    const inputsBeforeHelpEsc = terminalCalls.filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.data).length;
    terminalWindow.document.dispatchEvent(
      new terminalWindow.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    await new Promise(resolve => setTimeout(resolve, 20));
    const inputsAfterHelpEsc = terminalCalls.filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.data).length;
    check('Escape closes terminal help modal without sending ESC and returns focus to terminal canvas',
      !terminalHelpModal.classList.contains('open') &&
      inputsAfterHelpEsc === inputsBeforeHelpEsc &&
      terminalWindow.document.activeElement === terminalCanvas);
    copyAll.click();
    await new Promise(resolve => setTimeout(resolve, 30));
    check('desktop copy all reads model text including history', terminalWindow.copiedTerminalText === 'history\ncurrent');
    let unexpectedPrompts: unknown[] = [];
    terminalWindow.prompt = question => { unexpectedPrompts.push(question); return null; };
    const pressPlain = (key: string, extra: KeyboardEventInit = {}) => terminalWindow.document.dispatchEvent(
      new terminalWindow.KeyboardEvent('keydown', Object.assign({ key, bubbles: true, cancelable: true }, extra)));
    pressPlain('-');
    pressPlain('+');
    pressPlain('@', { ctrlKey: true, altKey: true });
    pressPlain('|', { ctrlKey: true, altKey: true });
    pressPlain('€', { ctrlKey: true, altKey: true });
    pressPlain(' ');
    pressPlain('Enter');
    pressPlain('Backspace');
    pressPlain('F1');
    pressPlain('F10');
    pressPlain('n', { ctrlKey: true });
    pressPlain('l', { ctrlKey: true });
    pressPlain('r', { ctrlKey: true });
    pressPlain('a', { ctrlKey: true });
    pressPlain('h', { ctrlKey: true });
    await new Promise(resolve => setTimeout(resolve, 30));
    const typedPayloads = terminalCalls
      .filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.data)
      .map(call => Buffer.from(call.body.data, 'base64').toString('utf8'));
    check('typing -, +, AltGr symbols, Space, Enter, Backspace, F1, F10, and Ctrl+N/L/R/A/H in desktop terminal sends bytes to PTY without triggering Commander popups',
      unexpectedPrompts.length === 0 &&
      typedPayloads.includes('-') &&
      typedPayloads.includes('+') &&
      typedPayloads.includes('@') &&
      typedPayloads.includes('|') &&
      typedPayloads.includes('€') &&
      typedPayloads.includes(' ') &&
      typedPayloads.includes('\r') &&
      typedPayloads.includes('\x7f') &&
      typedPayloads.includes('\x1b[11~') &&
      typedPayloads.includes('\x1b[21~') &&
      typedPayloads.includes('\x0e') &&
      typedPayloads.includes('\x0c') &&
      typedPayloads.includes('\x12') &&
      typedPayloads.includes('\x01') &&
      typedPayloads.includes('\x08'),
      'prompts=' + JSON.stringify(unexpectedPrompts) + ' typed=' + JSON.stringify(typedPayloads));
    const press = (key: string, shift: boolean) => terminalWindow.document.dispatchEvent(
      new terminalWindow.KeyboardEvent('keydown', { key, ctrlKey: true, shiftKey: !!shift, cancelable: true }));
    press('c', true);
    press('v', true);
    press('v', false);
    press('c', false);
    await new Promise(resolve => setTimeout(resolve, 30));
    const inputs = terminalCalls.filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.data);
    check('Ctrl+Shift+C reads the terminal selection in a desktop window',
      terminalCalls.some(call => call && String(call.path).indexOf('/api/terminal/selection') === 0),
      JSON.stringify(terminalCalls.map(call => call && call.path)));
    check('Ctrl+V and Ctrl+Shift+V each paste once into the shell',
      inputs.filter(call => Buffer.from(call.body.data, 'base64').toString() === 'pasted text').length === 2,
      JSON.stringify(inputs.map(call => call.body.data)));
    check('a plain Ctrl+C still reaches the shell as its interrupt',
      inputs.some(call => call.body.data === Buffer.from('\x03').toString('base64')),
      JSON.stringify(inputs.map(call => call.body.data)));
    const termCanvas = child.querySelector('canvas.terminal-canvas');
    termCanvas.dispatchEvent(new terminalWindow.MouseEvent('mousedown', { button: 0, detail: 1, clientX: 0, clientY: 0, cancelable: true }));
    terminalWindow.document.dispatchEvent(new terminalWindow.MouseEvent('mousemove', { button: 0, clientX: 27, clientY: 0, cancelable: true }));
    terminalWindow.document.dispatchEvent(new terminalWindow.MouseEvent('mouseup', { button: 0, clientX: 27, clientY: 0 }));
    await new Promise(resolve => setTimeout(resolve, 25));
    const rightPasteEvt = new terminalWindow.MouseEvent('contextmenu', { button: 2, cancelable: true });
    termCanvas.dispatchEvent(rightPasteEvt);
    await new Promise(resolve => setTimeout(resolve, 25));
    const afterRightClickInputs = terminalCalls.filter(call => call && call.path === '/api/terminal/input' && call.body && call.body.data);
    check('right-clicking terminal canvas pastes even immediately after selecting text',
      rightPasteEvt.defaultPrevented &&
      afterRightClickInputs.filter(call => Buffer.from(call.body.data, 'base64').toString() === 'pasted text').length === 3,
      JSON.stringify(afterRightClickInputs.map(call => call.body.data)));
    terminalPage.window.close();
  }
  check('boot queried the status', paths.includes('/api/status'));
  doc.body.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'P', ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true }));
  check('action center opens from the keyboard and focuses search',
    doc.getElementById('actionCenterModal').classList.contains('open') && doc.activeElement.id === 'actionCenterSearch');
  const actionSearch = doc.getElementById('actionCenterSearch');
  actionSearch.value = 'backup and restore';
  actionSearch.dispatchEvent(new window.Event('input', { bubbles: true }));
  actionSearch.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  check('action center opens the real backup dialog through its menu action',
    !doc.getElementById('actionCenterModal').classList.contains('open') && doc.getElementById('fullBackupModal').classList.contains('open'));
  window.closeFullBackup();
  window.openActionCenter();
  doc.getElementById('actionCenterSearch').dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  check('Escape closes the action center', !doc.getElementById('actionCenterModal').classList.contains('open'));
  doc.getElementById('localPathInput').dispatchEvent(new window.KeyboardEvent('keydown', { key: 'P', ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true }));
  check('action center shortcut does not intercept typing in fields', !doc.getElementById('actionCenterModal').classList.contains('open'));
  check('vault password fields leave length policy to the service',
    doc.getElementById('vaultPassword').minLength < 0 &&
      doc.getElementById('vaultPassword').maxLength < 0 &&
      doc.getElementById('vaultPasswordConfirm').maxLength < 0);
  check('boot listed the local pane', paths.includes('/api/local/list'));
  check('boot listed the remote pane', paths.includes('/api/remote/list'));

  const localPathInput = doc.getElementById('localPathInput');
  localPathInput.value = '/tmp/enter-local';
  const localCallsBeforeEnter = calls.length;
  const localEnter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
  localPathInput.dispatchEvent(localEnter);
  await new Promise(resolve => setTimeout(resolve, 20));
  const localEnterCall = calls.slice(localCallsBeforeEnter).find(call => call.path === '/api/local/list');
  check('Enter in the local path field loads the field value without suppressing default behavior',
    !!localEnterCall && new URL(localEnterCall.url!, 'http://localhost').searchParams.get('path') === '/tmp/enter-local' &&
      !localEnter.defaultPrevented);

  const remotePathInput = doc.getElementById('remotePathInput');
  remotePathInput.value = '/tmp/enter-remote';
  const remoteCallsBeforeEnter = calls.length;
  const remoteEnter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
  remotePathInput.dispatchEvent(remoteEnter);
  await new Promise(resolve => setTimeout(resolve, 20));
  const remoteEnterCall = calls.slice(remoteCallsBeforeEnter).find(call => call.path === '/api/remote/list');
  check('Enter in the remote path field loads the field value without suppressing default behavior',
    !!remoteEnterCall && new URL(remoteEnterCall.url!, 'http://localhost').searchParams.get('path') === '/tmp/enter-remote' &&
      !remoteEnter.defaultPrevented);

  const originalQuickConnect = window.quickConnectFromPane;
  let quickConnectCalls = 0;
  window.quickConnectFromPane = () => { quickConnectCalls += 1; };
  const quickEnter = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
  doc.getElementById('quickHost').dispatchEvent(quickEnter);
  window.quickConnectFromPane = originalQuickConnect;
  check('Enter in the quick-connect grid invokes one connect action and prevents default',
    quickConnectCalls === 1 && quickEnter.defaultPrevented);
  const previousTabsOpen = responses['/api/tabs/open'];
  const previousQuickHost = doc.getElementById('quickHost').value;
  const previousQuickProtocol = doc.getElementById('quickProtocol').value;
  const previousQuickPort = doc.getElementById('quickPort').value;
  responses['/api/tabs/open'] = { success: false, error: 'Port 70000 is out of range (1..65535).' };
  doc.getElementById('quickHost').value = 'port-validation.example';
  doc.getElementById('quickProtocol').value = 'sftp';
  doc.getElementById('quickPort').value = '70000';
  await window.quickConnectFromPane();
  const quickPortCall = calls.filter(call => call.path === '/api/tabs/open').pop();
  check('quick connect forwards an out-of-range port for service validation',
    !!quickPortCall && JSON.parse(quickPortCall.options.body).session.port === 70000);
  doc.getElementById('quickHost').value = previousQuickHost;
  doc.getElementById('quickProtocol').value = previousQuickProtocol;
  doc.getElementById('quickPort').value = previousQuickPort;
  responses['/api/tabs/open'] = previousTabsOpen;

  check('Commander opens with the dark theme',
    doc.documentElement.dataset.theme === 'dark' && themeCss.includes('--bg: #0e131a'));
  check('app icon contains embedded artwork', iconSvg.includes('data:image/png;base64,'));
  check('Commander menu matches the Local / Mark / Files layout',
    ['Local', 'Mark', 'Files', 'Commands', 'Tabs', 'Options', 'Remote', 'Help']
      .every(label => Array.from(doc.querySelectorAll('.menu-item')).some(item => item.textContent.trim() === label)));
  check('function keys are documented in the help section',
    doc.querySelectorAll('.function-keys .fn-key').length === 0 &&
      text('helpModal').indexOf('F5 copy') >= 0);
  check('help describes the session manager and per-tab connections',
    text('helpModal').includes('opens the site manager. Each tab keeps its own connection open.'));
  check('transfer settings identify the built-in console',
    text('transferModal').includes("built-in console's get and put commands"));
  check('local pane rendered 3 rows',
    doc.getElementById('localFileList').children.length === 3,
    doc.getElementById('localFileList').children.length);
  check('remote pane rendered 2 rows',
    doc.getElementById('remoteFileList').children.length === 2);
  check('one session tab', doc.getElementById('tabStrip').children.length === 1);
  check('connected badge', text('statusBadge').startsWith('Connected'), text('statusBadge'));
  check('host key notice shown for a wildcard session',
    doc.getElementById('hostKeyBar').style.display === 'flex',
    doc.getElementById('hostKeyBar').style.display);
  check('queue tab counts 2 tasks', text('tabQueueBtn') === 'Transfer Queue (2)', text('tabQueueBtn'));
  check('queue rendered a progress bar',
    doc.getElementById('queueList').innerHTML.indexOf('progress-bar') >= 0);
  check('failed task offers Retry',
    doc.getElementById('queueList').innerHTML.indexOf('Retry') >= 0);
  const queuedRetry = [...doc.querySelectorAll('#queueList button')]
    .find(button => button.textContent === 'Retry');
  const previousRetryResponse = responses['/api/queue/retry'];
  responses['/api/queue/retry'] = { success: true };
  const beforeRenderedRetry = calls.filter(call => call.path === '/api/queue/retry').length;
  if (queuedRetry) queuedRetry.click();
  await new Promise(resolve => setTimeout(resolve, 10));
  const renderedRetryCall = calls.filter(call => call.path === '/api/queue/retry').slice(beforeRenderedRetry).pop();
  check('transfer queue Retry button uses a listener instead of a generated inline handler',
    !!queuedRetry && !queuedRetry.hasAttribute('onclick') && !!renderedRetryCall &&
    JSON.parse(renderedRetryCall.options.body).task_id === 2);
  if (previousRetryResponse === undefined) delete responses['/api/queue/retry'];
  else responses['/api/queue/retry'] = previousRetryResponse;
  check('sizes are formatted', text('localFileList').indexOf('1.0 MB') >= 0, text('localFileList'));

  // Android share captures the selected pane and tab before awaiting native
  // staging. No chooser is opened without confirmation or for directories.
  {
    const core = window.SSHBossCore;
    const shares: JsonBody[] = [];
    let failShare = false;
    window.SSHBossCore = new Proxy(core, { get(target, key) {
      if (key === 'hostCapabilities') return () => target.hostCapabilities(window.__testHostCapabilities('android'));
      if (key === 'shareFiles') return async (source: JsonBody) => { shares.push(source); if (failShare) throw new Error('provider refused'); };
      return Reflect.get(target, key);
    }});
    window.focusPane('local');
    window.clearFocusedSelection();
    doc.getElementById('localFileList').children[0].click();
    await window.shareSelectedFiles();
    check('Android share sends the selected local file and directory', shares.length === 1 && shares[0].side === 'local' && shares[0].directory === '/tmp/slowlocal' && shares[0].names[0] === 'a.txt');
    // The host answers when the chooser opened. A share is a grant, and a page
    // that says "shared" promises a delivery nothing has confirmed.
    const shareToast = doc.getElementById('toast');
    check('Android share says the chooser opened rather than that files were sent',
      shareToast.className.indexOf('show') >= 0 &&
      shareToast.textContent.indexOf('chooser is open') >= 0 &&
      !/\b(shared|sent|uploaded|delivered)\b/.test(shareToast.textContent),
      shareToast.textContent);
    mockState.confirmResult = false;
    await window.shareSelectedFiles();
    mockState.confirmResult = true;
    check('Android share asks for consent before staging', shares.length === 1);
    window.focusPane('remote');
    window.clearFocusedSelection();
    doc.getElementById('remoteFileList').children[0].click();
    await window.shareSelectedFiles();
    check('Android share keeps the selected remote tab and directory', shares.length === 2 && shares[1].side === 'remote' && shares[1].tab === 1 && shares[1].directory === '/tmp/slowremote' && shares[1].names[0] === 'keep.txt');
    failShare = true;
    shareToast.className = '';
    shareToast.textContent = '';
    await window.shareSelectedFiles();
    check('Android share reports provider errors', shares.length === 3 && lastLogLine().includes('provider refused'));
    // The staging notice may stay up, but nothing may say a chooser opened when
    // the host refused before there was one.
    check('a refused share does not claim a chooser opened',
      shareToast.textContent.indexOf('chooser is open') < 0, shareToast.textContent);
    failShare = false;
    window.clearFocusedSelection();
    doc.getElementById('remoteFileList').children[1].click();
    await window.shareSelectedFiles();
    check('Android share rejects directories before invoking the host', shares.length === 3);
    window.clearFocusedSelection();
    window.SSHBossCore = core;
  }

  // A desktop terminal must use the native invoker object's method, not call
  // the object as a function and silently fall back to the modal.
  {
    const internals = window.__TAURI_INTERNALS__;
    const originalInvoke = internals.invoke;
    const priorTerminal = responses['/api/session/terminal'];
    const windows: InvokeArgs[] = [];
    responses['/api/session/terminal'] = { success: true, terminal: 'term-77', cols: 100, rows: 30 };
    internals.invoke = async (command: string, args: InvokeArgs) => {
      if (command === 'sshboss_open_terminal_window') {
        windows.push(args);
        return { label: 'terminal-term-77' };
      }
      return originalInvoke(command, args);
    };
    const opened = await window.openTerminal();
    check('desktop terminal opens a separate native window', opened && windows.length === 1 &&
      windows[0].terminal === 'term-77' && windows[0].cols === 100 && windows[0].rows === 30 &&
      !doc.getElementById('terminalModal').classList.contains('open'));
    internals.invoke = async (command: string, args: InvokeArgs) => {
      if (command === 'sshboss_open_terminal_window') throw new Error('window manager refused');
      return originalInvoke(command, args);
    };
    let closedBefore = calls.filter(call => call.path === '/api/terminal/close').length;
    const inputBefore = calls.filter(call => call.path === '/api/terminal/input').length;
    const refused = await window.openTerminal(null, false, 'must-not-run');
    let closes = calls.filter(call => call.path === '/api/terminal/close');
    check('a refused desktop window reports an error, closes its shell and never opens the modal',
      refused === false && lastLogLine().includes('window manager refused') &&
      lastLogLine().includes('Cannot open a separate terminal window.') &&
      !doc.getElementById('terminalModal').classList.contains('open') &&
      closes.length === closedBefore + 1 && JSON.parse(closes.at(-1)!.options.body).terminal === 'term-77' &&
      calls.filter(call => call.path === '/api/terminal/input').length === inputBefore);
    internals.invoke = async (command: string, args: InvokeArgs) => command === 'sshboss_open_terminal_window'
      ? {} : originalInvoke(command, args);
    closedBefore = closes.length;
    const missingLabel = await window.openTerminal();
    closes = calls.filter(call => call.path === '/api/terminal/close');
    check('a desktop window with no label closes the shell without opening the modal',
      missingLabel === false && lastLogLine().includes('no window label') &&
      !doc.getElementById('terminalModal').classList.contains('open') && closes.length === closedBefore + 1);
    const priorClose = responses['/api/terminal/close'];
    responses['/api/terminal/close'] = { success: false, error: 'close refused' };
    const failedClose = await window.openTerminal();
    check('a failed terminal cleanup is reported alongside the window failure',
      failedClose === false && lastLogLine().includes('Cannot close the terminal session.') &&
      lastLogLine().includes('close refused') && !doc.getElementById('terminalModal').classList.contains('open'));
    responses['/api/terminal/close'] = priorClose;
    closes = calls.filter(call => call.path === '/api/terminal/close');
    const core = window.SSHBossCore;
    for (const platform of ['linux', 'windows', 'unknown']) {
      window.SSHBossCore = new Proxy(core, { get(target, key) {
        if (key === 'nativeInvoker') return () => null;
        if (key === 'hostCapabilities') return () => target.hostCapabilities(
          platform === 'unknown' ? null : window.__testHostCapabilities(platform));
        return Reflect.get(target, key);
      }});
      closedBefore = closes.length;
      const noBridge = await window.openTerminal();
      closes = calls.filter(call => call.path === '/api/terminal/close');
      check(`a missing ${platform} window bridge closes the shell without opening the modal`,
        noBridge === false && lastLogLine().includes('bridge is unavailable') &&
        !doc.getElementById('terminalModal').classList.contains('open') && closes.length === closedBefore + 1);
    }
    window.SSHBossCore = core;
    window.SSHBossCore = new Proxy(core, { get(target, key) {
      if (key === 'hostCapabilities') return () => target.hostCapabilities(window.__testHostCapabilities('android'));
      return Reflect.get(target, key);
    }});
    internals.invoke = async (command: string, args: InvokeArgs) => {
      if (command === 'sshboss_open_terminal_window') { windows.push(args); throw new Error('not available on Android'); }
      return originalInvoke(command, args);
    };
    await window.openTerminal();
    check('Android opens the in-app terminal without requesting a desktop window',
      windows.length === 1 && doc.getElementById('terminalModal').classList.contains('open'));
    window.closeTerminal();
    window.SSHBossCore = core;
    internals.invoke = originalInvoke;
    responses['/api/session/terminal'] = priorTerminal;
  }

  // Selecting a file, then opening the editor on the remote side.
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  check('clicking a row selects it',
    doc.getElementById('remoteFileList').children[0].className === 'selected',
    doc.getElementById('remoteFileList').children[0].className);
  check('summary counts the selection', text('remoteSummary').indexOf('1 selected') >= 0,
    text('remoteSummary'));

  await window.viewSelected('remote');
  await new Promise(resolve => setTimeout(resolve, 80));
  check('F3 opens the selected remote text file read-only',
    doc.getElementById('editorModal').className.indexOf('open') >= 0 &&
      window.isEditorReadOnly() &&
      doc.getElementById('editorSaveBtn').style.display === 'none');
  window.closeEditor();
  await window.editSelected('remote');
  await new Promise(resolve => setTimeout(resolve, 100));
  check('F4 opens the selected remote file in the editor', doc.getElementById('editorModal').className.indexOf('open') >= 0);
  check('editor loaded the content', window.getEditorValue() === 'keep\n',
    JSON.stringify(window.getEditorValue()));

  // Editing marks it dirty, saving posts the new content.
  window.setEditorValue('keep\nmore\n');
  check('editing marks the file dirty', text('editorStatus').indexOf('Modified') >= 0,
    text('editorStatus'));
  await window.saveEditorFile();
  await new Promise(resolve => setTimeout(resolve, 100));
  const save = calls.filter(call => call.path === '/api/remote/save').pop();
  check('save posted the new content',
    save && JSON.parse(save.options.body).content === 'keep\nmore\n');
  check('remote save sent the opened strong validator',
    save && JSON.parse(save.options.body).base_etag === '"editor-v1"');

  // A remote file with no server ETag instead guards its save with the
  // checksum returned for the bytes that were read.
  const originalRemoteEditChecksum = responses['/api/remote/edit'];
  responses['/api/remote/edit'] = { success: true, path: '/tmp/slowremote/keep.txt',
    content: 'keep\n',
    info: { size: 5, mtime: 1791875272, mtime_ns: '1791875272', etag: null,
      checksum_sha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' } };
  await window.openEditor('/tmp/slowremote/keep.txt', 'remote', false);
  await new Promise(resolve => setTimeout(resolve, 100));
  window.setEditorValue('keep\nchecksum\n');
  await window.saveEditorFile();
  await new Promise(resolve => setTimeout(resolve, 100));
  const checksumSave = calls.filter(call => call.path === '/api/remote/save').pop();
  check('checksum-guarded save sent base_checksum',
    checksumSave && JSON.parse(checksumSave.options.body).base_checksum
      === '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef');
  responses['/api/remote/edit'] = originalRemoteEditChecksum;
  await window.openEditor('/tmp/slowremote/keep.txt', 'remote', false);
  await new Promise(resolve => setTimeout(resolve, 100));

  // The in-page editor polls for external changes: a clean buffer reloads,
  // a dirty buffer warns instead of losing the edits.
  const originalRemoteEdit = responses['/api/remote/edit'];
  responses['/api/remote/edit'] = { success: true, path: '/tmp/slowremote/keep.txt',
    content: 'keep\n', info: { size: 5, mtime: 1791875272, mtime_ns: '1791875272' } };
  await window.pollEditorFile();
  await new Promise(resolve => setTimeout(resolve, 80));
  check('a clean editor reloads when the file changes on disk',
    window.getEditorValue() === 'keep\n',
    JSON.stringify(window.getEditorValue()));
  window.setEditorValue('dirty edit\n');
  responses['/api/remote/edit'] = { success: true, path: '/tmp/slowremote/keep.txt',
    content: 'keep\n', info: { size: 5, mtime: 1791875273, mtime_ns: '1791875273' } };
  await window.pollEditorFile();
  check('a dirty editor warns instead of reloading',
    text('editorStatus').indexOf('reload before saving') >= 0,
    text('editorStatus'));
  responses['/api/remote/edit'] = originalRemoteEdit;
  window.closeEditor();

  // Local and remote panels use the same bounded editor workflow.
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.editSelected('local');
  await new Promise(resolve => setTimeout(resolve, 80));
  check('F4 edits a local text file too',
    window.getEditorValue() === 'local text\n' &&
      !window.isEditorReadOnly());
  window.setEditorValue('edited locally\n');
  await window.saveEditorFile();
  await new Promise(resolve => setTimeout(resolve, 80));
  const localSave = calls.filter(call => call.path === '/api/local/save').pop();
  check('local save posts the content and conflict timestamp',
    localSave && JSON.parse(localSave.options.body).content === 'edited locally\n' &&
      JSON.parse(localSave.options.body).base_mtime_ns === 1791875271000000000);
  window.closeEditor();

  // The built-in editor is a real CodeMirror view, not a textarea: it renders
  // gutters and highlighting, rebuilds cleanly per file, and its view mode
  // makes the document non-editable at the view level, not just in state.
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.editSelected('remote');
  await new Promise(resolve => setTimeout(resolve, 80));
  check('the editor mounts with line numbers and a code surface',
    !!doc.querySelector('#editorHost .cm-gutters .cm-lineNumbers') &&
      !!doc.querySelector('#editorHost .cm-content'),
    doc.getElementById('editorHost').innerHTML.slice(0, 120));
  check('the editor reports the loaded text',
    window.getEditorValue() === 'keep\n');
  check('edit mode keeps the document editable at the view level',
    doc.querySelector('#editorHost .cm-content').getAttribute('contenteditable') ===
      'true');
  window.closeEditor();
  await window.viewSelected('remote');
  await new Promise(resolve => setTimeout(resolve, 80));
  check('view mode makes the document non-editable at the view level',
    doc.querySelector('#editorHost .cm-content').getAttribute('contenteditable') ===
      'false');
  window.closeEditor();

  // While the editor holds the keyboard, the pane shortcuts stay out of the
  // way: CodeMirror's content is a contenteditable div, not a textarea.
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.editSelected('remote');
  await new Promise(resolve => setTimeout(resolve, 80));
  const editorContent = doc.querySelector('#editorHost .cm-content');
  const listCallsBefore = calls.filter(call => call.path === '/api/remote/list').length;
  editorContent.dispatchEvent(new window.KeyboardEvent('keydown', {
    key: 'Backspace', bubbles: true, cancelable: true }));
  await new Promise(resolve => setTimeout(resolve, 80));
  check('Backspace in the editor does not navigate the pane up',
    calls.filter(call => call.path === '/api/remote/list').length === listCallsBefore);
  const remoteSelection = window.selectedNames('remote').join(',');
  editorContent.dispatchEvent(new window.KeyboardEvent('keydown', {
    key: 'a', ctrlKey: true, bubbles: true, cancelable: true }));
  check('Ctrl+A in the editor does not select the whole remote pane',
    window.selectedNames('remote').join(',') === remoteSelection);
  const savesBeforeEditorKeys = calls.filter(call => call.path === '/api/remote/save').length;
  editorContent.dispatchEvent(new window.KeyboardEvent('keydown', {
    key: 's', ctrlKey: true, bubbles: true, cancelable: true }));
  await new Promise(resolve => setTimeout(resolve, 120));
  check('Ctrl+S in the editor saves the file',
    calls.filter(call => call.path === '/api/remote/save').length ===
      savesBeforeEditorKeys + 1);
  window.closeEditor();

  // Synchronize: preview renders the plan.
  window.openSynchronize();
  check('sync dialog prefills the panes', doc.getElementById('syncLocal').value === '/tmp/slowlocal');
  await window.previewSynchronization();
  await new Promise(resolve => setTimeout(resolve, 100));
  check('plan listed four items',
    doc.getElementById('syncPreview').children.length === 4,
    doc.getElementById('syncPreview').children.length);
  check('plan summary mentions the conflict',
    text('syncSummary').indexOf('1 conflict') >= 0, text('syncSummary'));
  check('plan items are colour coded by action',
    doc.getElementById('syncPreview').innerHTML.indexOf('plan-item conflict') >= 0);
  doc.getElementById('syncMode').value = 'both';
  await window.runSynchronization();
  await new Promise(resolve => setTimeout(resolve, 100));
  const run = calls.filter(call => call.path === '/api/sync/run').pop();
  check('running the plan posts the settings',
    run && JSON.parse(run.options.body).mode === 'both');
  check('the contents are one of the comparisons offered',
    options('syncCriteria').some(option => option.value === 'checksum') &&
    options('syncCriteria').some(option => option.value === 'time,checksum'),
    options('syncCriteria').map(option => option.value).join('|'));

  // In the 'both' direction the record of the previous synchronization
  // decides, so the dialog stops offering the comparisons the console would
  // refuse there rather than letting a preview fail on one of them.
  doc.getElementById('syncMode').value = 'both';
  doc.getElementById('syncMode').dispatchEvent(new window.Event('change', { bubbles: true }));
  check('the both direction refuses the comparisons it cannot make',
    options('syncCriteria').filter(option => option.disabled)
      .map(option => option.value).join('|') === 'checksum|time,checksum|size,checksum|time,size,checksum|none',
    options('syncCriteria').filter(option => option.disabled)
      .map(option => option.value).join('|'));
  check('the both direction keeps a comparison it can make',
    value('syncCriteria') === 'time', value('syncCriteria'));
  check('the both direction says what decides instead',
    text('syncHint').indexOf('previous synchronization') >= 0, text('syncHint'));
  doc.getElementById('syncMode').value = 'local';
  doc.getElementById('syncMode').dispatchEvent(new window.Event('change', { bubbles: true }));
  check('a one-way direction offers every comparison again',
    options('syncCriteria').every(option => !option.disabled));

  // A list of comparisons reaches the console as the client got it, and the
  // default one is left out of the command line.
  doc.getElementById('syncCriteria').value = 'time,checksum';
  await window.runSynchronization();
  await new Promise(resolve => setTimeout(resolve, 100));
  const listed = calls.filter(call => call.path === '/api/sync/run').pop();
  check('the chosen comparison is posted with the plan',
    listed && JSON.parse(listed.options.body).criteria === 'time,checksum',
    listed && listed.options.body);

  // Filename search remains the default. Content search is opt-in, carries
  // its literal query to the backend, reports its scan budget and escapes
  // matched text before rendering a snippet.
  window.openSearch();
  doc.getElementById('searchPattern').value = '*.txt';
  await window.runSearch();
  await new Promise(resolve => setTimeout(resolve, 100));
  check('filename search lists one match',
    text('searchSummary').indexOf('1 match') >= 0, text('searchSummary'));
  let searchCall = calls.filter(call => call.path === '/api/remote/search').pop();
  check('filename search stays in name-only mode',
    searchCall && JSON.parse(searchCall.options.body).search_contents === false);

  const searchContents = doc.getElementById('searchContents');
  searchContents.checked = true;
  searchContents.dispatchEvent(new window.Event('change', { bubbles: true }));
  check('content query is revealed when enabled',
    doc.getElementById('searchTextRow').style.display === 'flex');
  doc.getElementById('searchText').value = 'needle';
  await window.runSearch();
  await new Promise(resolve => setTimeout(resolve, 100));
  searchCall = calls.filter(call => call.path === '/api/remote/search').pop();
  check('content search posts its literal query',
    searchCall && JSON.parse(searchCall.options.body).content_query === 'needle' &&
      JSON.parse(searchCall.options.body).search_contents === true);
  check('content search reports scanned and skipped files',
    text('searchSummary').indexOf('4 file(s) scanned, 1 skipped') >= 0,
    text('searchSummary'));
  check('content match snippet is safely escaped',
    doc.getElementById('searchResults').innerHTML.indexOf('Needle &lt;example&gt;') >= 0,
    doc.getElementById('searchResults').innerHTML);

  // Site manager.
  window.openSiteManager();
  await new Promise(resolve => setTimeout(resolve, 150));
  check('site manager lists the stored session',
    doc.getElementById('siteList').children.length === 1 &&
    doc.getElementById('siteList').textContent.indexOf('GUI/test') >= 0);
  doc.getElementById('siteList').children[0].dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  check('clicking a site fills the form', doc.getElementById('siteHost').value === '127.0.0.1',
    doc.getElementById('siteHost').value);
  check('auto reconnect is off by default with a 30 second interval',
    !doc.getElementById('siteAutoReconnect').checked && doc.getElementById('siteAutoReconnectSeconds').value === '30');
  doc.getElementById('siteTunnel').checked = true;
  doc.getElementById('siteTunnelHost').value = 'jump.example';
  const priorJumps = '[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]';
  doc.getElementById('siteTunnelPriorHops').value = priorJumps;
  doc.getElementById('siteAutoReconnect').checked = true;
  doc.getElementById('siteAutoReconnectSeconds').value = '12';
  check('port row sits directly below hostname row and alt port row sits directly below alt hostname row',
    doc.getElementById('siteHost').closest('.form-row').nextElementSibling === doc.getElementById('sitePort').closest('.form-row') &&
    doc.getElementById('siteAltHost').closest('.form-row').nextElementSibling === doc.getElementById('siteAltPort').closest('.form-row'));
  doc.getElementById('siteAltHost').value = 'backup.example.test';
  doc.getElementById('siteAltPort').value = '2222';
  doc.getElementById('siteAltFallback').checked = true;
  await window.saveSite();
  await new Promise(resolve => setTimeout(resolve, 100));
  const saved = calls.filter(call => call.path === '/api/sessions/save').pop()!;
  check('saved site carries the ordered additional SSH jumps',
    JSON.parse(saved.options.body).session.tunnel_prior_hops === priorJumps);
  check('saved site sends the reconnect toggle and interval',
    JSON.parse(saved.options.body).session.auto_reconnect === true &&
    JSON.parse(saved.options.body).session.auto_reconnect_seconds === 12);
  doc.getElementById('siteAutoReconnectSeconds').value = '0';
  const previousSaveResponse = responses['/api/sessions/save'];
  responses['/api/sessions/save'] = {success: false,
    error: 'Auto reconnect time must be an integer from 1 to 3600 seconds and its switch must be a boolean.'};
  const beforeInvalidReconnect = calls.filter(call => call.path === '/api/sessions/save').length;
  await window.saveSite();
  const invalidReconnectSave = calls.filter(call => call.path === '/api/sessions/save').pop()!;
  check('invalid reconnect interval reaches the service and surfaces its refusal',
    calls.filter(call => call.path === '/api/sessions/save').length === beforeInvalidReconnect + 1 &&
    JSON.parse(invalidReconnectSave.options.body).session.auto_reconnect_seconds === 0 &&
    lastLogLine().includes('1 to 3600'));
  if (previousSaveResponse === undefined) delete responses['/api/sessions/save'];
  else responses['/api/sessions/save'] = previousSaveResponse;
  window.fillSiteForm({name: 'settings', protocol: 'sftp', host: 'test', auto_reconnect: true, auto_reconnect_seconds: 17});
  check('stored auto reconnect settings populate the form',
    doc.getElementById('siteAutoReconnect').checked && doc.getElementById('siteAutoReconnectSeconds').value === '17');
  window.fillSiteForm({name: 'GUI/test', protocol: 'sftp', host: '127.0.0.1', port: 2222, username: 'user'});
  check('saving posts alternate hostname, alternate port and fallback setting',
    JSON.parse(saved.options.body).session.alt_hostname === 'backup.example.test' &&
    JSON.parse(saved.options.body).session.alt_port === 2222 &&
    JSON.parse(saved.options.body).session.alt_fallback === true);
  check('saving posts the name', saved && JSON.parse(saved.options.body).name === 'GUI/test');
  check('saving an existing site without a stored password posts no password',
    saved && !JSON.parse(saved.options.body).session.password);

  const oldPrompt = window.prompt;
  const copyCallsBefore = calls.filter(call => call.path === '/api/sessions/copy').length;
  window.prompt = () => null;
  await window.copySite();
  check('cancelling a site copy does not make a request', calls.filter(call => call.path === '/api/sessions/copy').length === copyCallsBefore);
  window.prompt = () => 'GUI/test copy';
  responses['/api/sessions/copy'] = {success: true};
  await window.copySite();
  const copyCall = calls.filter(call => call.path === '/api/sessions/copy').pop();
  check('copy site copies the selected stored session under the requested name',
    copyCall && JSON.parse(copyCall.options.body).source === 'GUI/test' && JSON.parse(copyCall.options.body).name === 'GUI/test copy');
  delete responses['/api/sessions/copy'];
  window.prompt = oldPrompt;

  window.fillSiteForm({name: 'alt', protocol: 'sftp', host: 'primary.example', port: 22,
    alt_hostname: 'alternate.example', alt_port: 2202, alt_fallback: true});
  check('stored alternate settings populate the form including Alt Port',
    doc.getElementById('siteAltHost').value === 'alternate.example' &&
    doc.getElementById('siteAltPort').value === '2202' &&
    doc.getElementById('siteAltFallback').checked);
  doc.getElementById('siteAltHost').value = '';
  const saveResponseBeforeMissingAltHost = responses['/api/sessions/save'];
  responses['/api/sessions/save'] = {success: false, error: 'An alternate hostname is required when fallback is enabled.'};
  await window.saveSite();
  const missingAltSave = calls.filter(call => call.path === '/api/sessions/save').pop()!;
  check('fallback hostname requirement reaches the service',
    JSON.parse(missingAltSave.options.body).session.alt_fallback === true &&
      JSON.parse(missingAltSave.options.body).session.alt_hostname === '');
  check('fallback hostname service refusal is shown', errorLog().includes('An alternate hostname is required when fallback is enabled.'));
  if (saveResponseBeforeMissingAltHost === undefined) delete responses['/api/sessions/save'];
  else responses['/api/sessions/save'] = saveResponseBeforeMissingAltHost;
  doc.getElementById('siteAltHost').value = 'alternate.example';
  doc.getElementById('siteAltPort').value = '70000';
  const saveResponseBeforeAltPort = responses['/api/sessions/save'];
  responses['/api/sessions/save'] = {success: false, error: 'Port 70000 is out of range (1..65535).'};
  const badAltPortBefore = calls.filter(call => call.path === '/api/sessions/save').length;
  await window.saveSite();
  const invalidAltPortSave = calls.filter(call => call.path === '/api/sessions/save').pop()!;
  check('invalid Alt Port reaches the service',
    calls.filter(call => call.path === '/api/sessions/save').length === badAltPortBefore + 1 &&
    JSON.parse(invalidAltPortSave.options.body).session.alt_port === 70000);
  check('invalid Alt Port save surfaces the service refusal', errorLog().includes('Port 70000 is out of range'));
  if (saveResponseBeforeAltPort === undefined) delete responses['/api/sessions/save'];
  else responses['/api/sessions/save'] = saveResponseBeforeAltPort;
  const oldAltOpen = responses['/api/tabs/open'];
  responses['/api/tabs/open'] = {success: false, error: 'Port 70000 is out of range (1..65535).'};
  window.openModal('siteModal');
  await window.connectFromSiteManager(true);
  const invalidAltOpen = calls.filter(call => call.path === '/api/tabs/open').pop()!;
  check('invalid Alt Port on connect reaches the service',
    JSON.parse(invalidAltOpen.options.body).session.alt_port === 70000);
  check('invalid Alt Port on connect surfaces the service refusal', errorLog().includes('Port 70000 is out of range'));
  doc.getElementById('siteAltPort').value = '2202';
  responses['/api/tabs/open'] = {success: false, error: 'Test alternate failure'};
  window.openModal('siteModal');
  await window.connectFromSiteManager(true);
  const altOpen = calls.filter(call => call.path === '/api/tabs/open').pop()!;
  check('Alt Connect sends the alternate-selection flag and Alt Port without replacing the primary host/port',
    JSON.parse(altOpen.options.body).use_alt_host === true &&
    JSON.parse(altOpen.options.body).session.host === 'primary.example' &&
    JSON.parse(altOpen.options.body).session.port === 22 &&
    JSON.parse(altOpen.options.body).session.alt_hostname === 'alternate.example' &&
    JSON.parse(altOpen.options.body).session.alt_port === 2202);
  responses['/api/tabs/open'] = oldAltOpen;
  window.newSite();
  const missingAltBefore = calls.filter(call => call.path === '/api/tabs/open').length;
  responses['/api/tabs/open'] = {success: false, error: 'An alternate hostname is required.'};
  doc.getElementById('siteHost').value = 'primary.example';
  window.openModal('siteModal');
  await window.connectFromSiteManager(true);
  const missingAltOpen = calls.filter(call => call.path === '/api/tabs/open').pop()!;
  check('Alt Connect sends an empty alternate host to the service',
    calls.filter(call => call.path === '/api/tabs/open').length === missingAltBefore + 1 &&
      JSON.parse(missingAltOpen.options.body).use_alt_host === true &&
      JSON.parse(missingAltOpen.options.body).session.alt_hostname === '');
  check('Alt Connect surfaces the service refusal', errorLog().includes('An alternate hostname is required.'));
  responses['/api/tabs/open'] = oldAltOpen;
  window.newSite();
  check('new SSH sessions default to storing their password',
    doc.getElementById('siteRemember').checked);
  check('automatic sudo password use is off by default',
    !doc.getElementById('siteSudoPassword').checked);
  doc.getElementById('siteSudoPassword').checked = true;
  doc.getElementById('siteName').value = 'new-ssh-site';
  doc.getElementById('siteHost').value = 'new.example.test';
  doc.getElementById('siteUser').value = 'deploy';
  doc.getElementById('sitePass').value = 'ssh-password';
  await window.saveSite();
  const newSiteSave = calls.filter(call => call.path === '/api/sessions/save').pop();
  check('new SSH session saves its password when the default is kept',
    newSiteSave && JSON.parse(newSiteSave.options.body).session.password === 'ssh-password');
  check('automatic sudo password use is saved only when selected',
    newSiteSave && JSON.parse(newSiteSave.options.body).session.sudo_password_auto === true);

  check('private-key controls offer both browse and vault pickers for destination and tunnel keys',
    !!doc.getElementById('siteKeyBrowseBtn') && !!doc.getElementById('siteKeyVaultBtn') &&
      doc.getElementById('siteKeyFileInput').type === 'file' &&
      !!doc.getElementById('siteTunnelKeyBrowseBtn') && !!doc.getElementById('siteTunnelKeyVaultBtn') &&
      doc.getElementById('siteTunnelKeyFileInput').type === 'file');

  // The Local dir field opens a folder picker instead of being type-only.
  {
    const savedRoots = responses['/api/local/roots'];
    responses['/api/local/roots'] = { success: true, roots: [
      { path: '/tmp/slowlocal', label: 'Slow local', kind: 'posix', read_only: false },
      { path: '/', label: 'File system', kind: 'posix', read_only: false },
    ] };
    const localDir = doc.getElementById('siteLocalDir');
    localDir.value = '';
    doc.getElementById('siteLocalDirPickBtn')!.click();
    await new Promise(resolve => setTimeout(resolve, 60));
    const modal = doc.getElementById('folderPickerModal');
    const rows = Array.from(doc.querySelectorAll('.folder-picker-row'));
    check('local dir picker button opens the folder picker on the local listing',
      !!doc.getElementById('siteLocalDirPickBtn') && !!doc.getElementById('siteOtherLocalDirPickBtn') &&
      !!doc.getElementById('kudLocalPickBtn') && !!doc.getElementById('siteCaCertDirPickBtn') &&
      !!doc.getElementById('searchPathPickBtn') && !!doc.getElementById('transferPresetLocalDirPickBtn') &&
      !!doc.getElementById('x2goShareDirsPickBtn') &&
      modal.classList.contains('open') && rows.some(row => row.textContent === 'sub'),
      `${modal.className} rows=${rows.map(row => row.textContent).join(',')}`);
    rows.find(row => row.textContent === 'sub')!.click();
    await new Promise(resolve => setTimeout(resolve, 60));
    doc.getElementById('folderPickerChooseBtn')!.click();
    check('choosing a folder fills the Local dir field', localDir.value === '/tmp/slowlocal', localDir.value);
    if (savedRoots === undefined) delete responses['/api/local/roots'];
    else responses['/api/local/roots'] = savedRoots;
  }
  await window.openSshKeyVaultPicker();
  await new Promise(resolve => setTimeout(resolve, 20));
  const vaultKeyChoice = doc.querySelector('#sshKeyVaultList button');
  check('vault picker lists saved encrypted keys',
    doc.getElementById('sshKeyVaultModal').classList.contains('open') &&
      vaultKeyChoice && vaultKeyChoice.textContent === 'work-laptop-key');
  if (vaultKeyChoice) vaultKeyChoice.click();
  check('choosing a vault key fills its opaque encrypted reference',
    doc.getElementById('siteKey').value === 'vaultkey://0123456789abcdef0123456789abcdef' &&
      window.currentSiteForm().keyfile === 'vaultkey://0123456789abcdef0123456789abcdef');
  await window.openSshKeyVaultPicker('siteTunnelKey');
  await new Promise(resolve => setTimeout(resolve, 20));
  const tunnelKeyChoice = doc.querySelector('#sshKeyVaultList button');
  if (tunnelKeyChoice) tunnelKeyChoice.click();
  check('vault picker can target the SSH tunnel key field',
    doc.getElementById('siteTunnelKey').value === 'vaultkey://0123456789abcdef0123456789abcdef');
  const originalVaultKeys = responses['/api/vault/keys'];
  responses['/api/vault/keys/delete'] = { success: true, deleted: true };
  await window.openSshKeyVaultPicker();
  const deleteKey = doc.querySelector('#sshKeyVaultList .vault-key-delete');
  const keyDeletesBefore = calls.filter(call => call.path === '/api/vault/keys/delete').length;
  mockState.confirmResult = false;
  if (deleteKey) deleteKey.click();
  mockState.confirmResult = true;
  const deleteWarning = confirmMessages[confirmMessages.length - 1] || '';
  check('deleting a vault key requires confirmation and explains saved sites and backups',
    !!deleteKey && deleteWarning.includes('work-laptop-key') && deleteWarning.includes('stored sessions') &&
    deleteWarning.includes('backups') && calls.filter(call => call.path === '/api/vault/keys/delete').length === keyDeletesBefore);
  responses['/api/vault/keys'] = { success: true, keys: [] };
  if (deleteKey) deleteKey.click();
  await new Promise(resolve => setTimeout(resolve, 30));
  const deletedKeyCall = calls.filter(call => call.path === '/api/vault/keys/delete').pop();
  check('confirmed deletion sends only the reference and confirmation, clears current fields and refreshes the list',
    deletedKeyCall && JSON.parse(deletedKeyCall.options.body).reference === 'vaultkey://0123456789abcdef0123456789abcdef' &&
      JSON.parse(deletedKeyCall.options.body).confirm === true && !doc.getElementById('siteKey').value &&
      !doc.getElementById('siteTunnelKey').value && text('sshKeyVaultList').includes('No SSH keys'));
  responses['/api/vault/keys'] = originalVaultKeys;
  responses['/api/vault/keys/delete'] = { success: false, error: 'vault delete refused' };
  doc.getElementById('siteKey').value = 'vaultkey://0123456789abcdef0123456789abcdef';
  await window.openSshKeyVaultPicker();
  doc.querySelector('#sshKeyVaultList .vault-key-delete').click();
  await new Promise(resolve => setTimeout(resolve, 30));
  check('failed key deletion leaves the current selection and reports the error',
    doc.getElementById('siteKey').value === 'vaultkey://0123456789abcdef0123456789abcdef' && lastLogLine().includes('vault delete refused'));
  responses['/api/vault/keys/delete'] = { success: false, deleted: true, error: 'metadata cleanup failed' };
  responses['/api/vault/keys'] = { success: true, keys: [] };
  doc.querySelector('#sshKeyVaultList .vault-key-delete').click();
  await new Promise(resolve => setTimeout(resolve, 30));
  check('partial key deletion clears the deleted selection and reports metadata cleanup failure',
    !doc.getElementById('siteKey').value && lastLogLine().includes('metadata cleanup failed') &&
      text('sshKeyVaultList').includes('No SSH keys'));
  responses['/api/vault/keys'] = originalVaultKeys;
  window.closeModal('sshKeyVaultModal');
  delete responses['/api/vault/keys/delete'];
  const keyFileInput = doc.getElementById('siteKeyFileInput');
  Object.defineProperty(keyFileInput, 'files', { configurable: true, value: [{
    name: 'id_ed25519', size: 32, text: async () => '-----BEGIN OPENSSH PRIVATE KEY-----\\nfixture\\n',
  }] });
  await window.importSshKeyFile(keyFileInput);
  const keyImport = calls.filter(call => call.path === '/api/vault/keys/import').pop();
  check('browsed key content is sent to the vault import endpoint',
    keyImport && JSON.parse(keyImport.options.body).name === 'id_ed25519' &&
      JSON.parse(keyImport.options.body).private_key.includes('OPENSSH PRIVATE KEY'));
  check('imported key is used as an encrypted vault reference',
    doc.getElementById('siteKey').value === 'vaultkey://fedcba9876543210fedcba9876543210');

  // CLI terminal.
  window.switchTab('cli');
  doc.getElementById('cliInput').value = 'pwd ; ls';
  await window.execCliCommand();
  await new Promise(resolve => setTimeout(resolve, 100));
  check('terminal shows the command output',
    text('cliOutput').indexOf('/tmp/slowremote') >= 0, text('cliOutput').slice(-80));
  window.switchTab('log');
  await new Promise(resolve => setTimeout(resolve, 150));
  // The panel also holds what the page logged itself, so the backend's entry
  // is asked for by name rather than by a count of the whole panel.
  check('log tab renders entries', text('logOutput').includes('Connected'), text('logOutput'));
  window.switchTab('queue');

  // Keyboard shortcuts: Ctrl+A in the focused pane.
  doc.getElementById('localPane').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'a', ctrlKey: true, bubbles: true }));
  check('Ctrl+A selects every entry', text('localSummary').indexOf('3 selected') >= 0,
    text('localSummary'));
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  const uploadsBeforeF5 = calls.filter(call => call.path === '/api/transfer/upload').length;
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F5', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 80));
  const f5Upload = calls.filter(call => call.path === '/api/transfer/upload').pop();
  check('F5 copies from the focused local panel',
    calls.filter(call => call.path === '/api/transfer/upload').length === uploadsBeforeF5 + 1 &&
      f5Upload && JSON.parse(f5Upload.options.body).names.join(',') === 'a.txt');
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F6', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 100));
  const f6Move = calls.filter(call => call.path === '/api/transfer/move').pop();
  check('F6 queues a move to the opposite panel',
    f6Move && JSON.parse(f6Move.options.body).direction === 'upload' &&
      JSON.parse(f6Move.options.body).names.join(',') === 'a.txt');
  const localChmodBefore = calls.filter(call => call.path === '/api/local/chmod').length;
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F9', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 80));
  check('F9 opens properties for the focused panel',
    calls.filter(call => call.path === '/api/local/chmod').length > localChmodBefore);
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F1', bubbles: true }));
  check('F1 opens Help', doc.getElementById('helpModal').className.indexOf('open') >= 0);
  check('Help shows the build stamp as the version',
    /^SSHBoss \d{2}-\d{2}-\d{2}-\d{2}$/.test(doc.getElementById('buildVersion').textContent));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  check('Escape closes the modal', doc.getElementById('helpModal').className.indexOf('open') < 0);
  window.showHelp();
  const helpClose = doc.querySelector('#helpModal [data-close-modal="helpModal"]');
  if (helpClose) helpClose.click();
  check('shared modal-close listener closes a dialog from its button',
    !!helpClose && doc.getElementById('helpModal').className.indexOf('open') < 0);

  // F8 deletes the selection. The request carries the tab and, for the remote
  // side, the kind of each name as the pane listed it, because a delete of a
  // directory has to remove what is inside it and a rename to a file must not
  // be attempted on a tree.
  const deletesBefore = calls.filter(c => c.path === '/api/local/delete').length;
  const asksBefore = confirmMessages.length;
  // F9 above ran against the local pane, so the focus is already there; the
  // selection may have been consumed by the transfer the key asked for.
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F8', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 120));
  const localDelete = calls.filter(c => c.path === '/api/local/delete').pop();
  const localDeleteBody = localDelete ? JSON.parse(localDelete.options.body) : {};
  check('F8 deletes the selected local entry after asking',
    calls.filter(c => c.path === '/api/local/delete').length === deletesBefore + 1 &&
      confirmMessages.length === asksBefore + 1 &&
      localDeleteBody.tab === 1 && (localDeleteBody.names || []).join(',') === 'a.txt',
    localDelete ? localDelete.options.body : 'no delete request');
  doc.getElementById('remotePane').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.getElementById('remoteFileList').children[1]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F8', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 120));
  const remoteDelete = calls.filter(c => c.path === '/api/remote/delete').pop();
  const remoteDeleteBody = remoteDelete ? JSON.parse(remoteDelete.options.body) : {};
  check('F8 deletes a remote directory as a tree',
    !!remoteDelete && remoteDeleteBody.tab === 1 &&
      (remoteDeleteBody.names || []).length === 1 &&
      remoteDeleteBody.names[0] === 'testdir' && remoteDeleteBody.recursive === true,
    remoteDelete ? remoteDelete.options.body : 'no delete request');
  // A successful batch response may still report a failed, partially removed
  // tree. Its diagnostic must reach the persistent error log.
  const previousDeleteResponse = responses['/api/remote/delete'];
  responses['/api/remote/delete'] = { success: true, deleted: ['another.txt'],
    failed: [{ name: 'testdir', error: 'tree may be partially deleted' }] };
  doc.getElementById('remoteFileList').children[1]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F8', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 120));
  check('partial remote deletion is reported in the error log',
    lastLogLine().includes('testdir:') && lastLogLine().includes('tree may be partially deleted'), lastLogLine());
  responses['/api/remote/delete'] = previousDeleteResponse;
  // Declining the question sends nothing at all.
  const declinedBefore = calls.filter(c =>
    c.path === '/api/remote/delete' || c.path === '/api/local/delete').length;
  mockState.confirmResult = false;
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F8', bubbles: true }));
  await new Promise(resolve => setTimeout(resolve, 80));
  mockState.confirmResult = true;
  check('declining the delete question sends nothing',
    calls.filter(c => c.path === '/api/remote/delete' || c.path === '/api/local/delete')
      .length === declinedBefore);
  doc.getElementById('localPane').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));

  /* ---- The menu bar --------------------------------------------------- */
  /* A dropdown is an absolutely-positioned panel inside the bar, so it lives
   * in the bar's overflow. Any ancestor that clips its overflow - a scroll
   * container is the usual accident - hides the whole panel, and the menu
   * simply does not exist for the person clicking it. This happened twice: a
   * `overflow-x: auto` on the bar at desktop width and again in the narrow
   * rule, which is why no menu worked anywhere. */
  {
    // `themeCss` is the stylesheet the run was pointed at: the built one when
    // the harness is given `dist/index.html`, which is what CI and the release
    // run pass.
    const stylesheet = themeCss;
    // Every declaration of a selector, so a later rule cannot quietly reinstate
    // what an earlier one stopped doing.
    // The declarations of a selector, found without a regex so the CSS in the
    // test file cannot confuse the test: every `{...}` that follows the name.
    const declarationsOf = (selector: string, from = stylesheet) => {
      const found = [];
      let at = from.indexOf(selector);
      while (at !== -1) {
        const open = from.indexOf('{', at + selector.length);
        const close = from.indexOf('}', open);
        // Only a rule, not a mention in a comment or a longer selector.
        const before = from.slice(Math.max(0, at - 1), at);
        const after = from.slice(at + selector.length, open).trim();
        if (open !== -1 && close !== -1 && (before === '' || /[\s,}]/.test(before)) && after === '') {
          found.push(from.slice(open + 1, close));
        }
        at = from.indexOf(selector, at + selector.length);
      }
      return found;
    };
    // Which of the given rules make a scroll container, and so clip whatever
    // overflows them - which is where an absolutely-positioned dropdown lives.
    const clippingIn = (blocks: string[]) => blocks.flatMap((block) => {
      const entries = block.split(';').map((entry) => entry.trim());
      return ['overflow', 'overflow-x', 'overflow-y']
        .filter((prop) => entries.some((entry) =>
          entry.startsWith(`${prop}:`) && !entry.includes('visible')));
    });
    const wide = declarationsOf('.menu-bar');
    check('the menu bar is styled at all', wide.length > 0, JSON.stringify(wide));
    check('no rule for the menu bar clips the dropdowns it holds',
      clippingIn(wide).length === 0, JSON.stringify(clippingIn(wide)));
    const narrow = declarationsOf(
      '.menu-bar', stylesheet.slice(stylesheet.indexOf('@media (max-width: 720px)')),
    );
    check('the narrow menu bar does not clip them either',
      clippingIn(narrow).length === 0, JSON.stringify(clippingIn(narrow)));
    check('the bar wraps so every group stays reachable',
      wide.some((block) => block.includes('flex-wrap: wrap')), JSON.stringify(wide));

    /* The extra-keys row has two sources of visibility - a `visible` class the
     * shell toggles and a `hidden` attribute the page sets while a selection is
     * open - and the class was the more specific of the two. `hidden` then did
     * nothing at all: the row of Esc/Ctrl/arrow keys stayed on screen under the
     * copy bar. jsdom lays nothing out, so the rule that settles it is asserted
     * here rather than the geometry. */
    const extraKeysHidden = declarationsOf('.terminal-extra-keys.visible[hidden]');
    check('hiding the extra-keys row actually hides it',
      extraKeysHidden.some((block) => block.includes('display: none')),
      JSON.stringify(extraKeysHidden));

    /* ---- The design system ------------------------------------------- */
    /* The stylesheet is now built out of tokens, so the ways it can rot are
     * different from the ways a hand-written stylesheet rots. These four
     * checks each cover a failure this migration actually hit. */
    {
      // 1. A block that closes early leaves the declarations after it outside
      //    any rule. They are parsed, ignored, and every colour they define
      //    silently disappears - while the page still renders and every
      //    geometry test still passes. This is how the base palette died once.
      let depth = 0;
      let orphaned = 0;
      for (const line of stylesheet.split('\n')) {
        const code = line.split('/*')[0];
        const before = depth;
        depth += (code.match(/{/g) || []).length - (code.match(/}/g) || []).length;
        if (before === 0 && /^\s*--[a-z0-9-]+\s*:/.test(code)) orphaned += 1;
      }
      check('every declaration in the stylesheet is inside a rule', orphaned === 0,
        `${orphaned} token declarations sit outside any block`);
      check('the stylesheet braces balance', depth === 0, `unbalanced by ${depth}`);

      // 2. A var() with no definition is not an error in CSS: the property
      //    just does not apply, so a typo in a token name looks like styling
      //    that was never written.
      // Comments are stripped first: prose that names a token - including a
      // note explaining that one was undefined - is not a use of it.
      const code = stylesheet.replace(/\/\*[\s\S]*?\*\//g, '');
      const defined = new Set();
      for (const m of code.matchAll(/(--[a-z0-9-]+)\s*:/g)) defined.add(m[1]);
      const undefinedTokens = [...new Set([...code.matchAll(/var\((--[a-z0-9-]+)/g)]
        .map((m) => m[1]))].filter((name) => !defined.has(name));
      check('every token a rule uses is defined', undefinedTokens.length === 0,
        undefinedTokens.join(', '));

      // 3. The palette is the only source of colour. One-off hex inside a
      //    rule is how the light theme ended up with a dark blue glow.
      //    Comments are stripped first: this file documents the values it
      //    replaced, and quoting one is not painting with it.
      const body = stylesheet
        .slice(stylesheet.indexOf('* { box-sizing'))
        .replace(/\/\*[\s\S]*?\*\//g, '');
      const literals = [...new Set([
        ...(body.match(/#[0-9a-fA-F]{3,8}\b/g) || []),
        ...(body.match(/rgba?\([^)]*\)/g) || []),
      ])].filter((value) => !value.includes('transparent'));
      check('no rule paints a colour the palette does not name',
        literals.length === 0, literals.join(', '));

      // 4. Text has to be readable, and a placeholder is still text. Both
      //    themes are checked against every surface an input can sit on.
      const luminance = (hex: string) => {
        const value = hex.replace('#', '');
        const channels = [0, 2, 4].map((i) => parseInt(value.slice(i, i + 2), 16) / 255);
        return channels
          .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
          .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
      };
      const contrast = (a: string, b: string) => {
        const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
        return (hi + 0.05) / (lo + 0.05);
      };
      const valueOf = (name: string, from: string) => {
        const m = from.match(new RegExp(`${name}:\\s*(#[0-9a-fA-F]{6})`));
        return m ? m[1] : null;
      };
      const themes = {
        dark: stylesheet.slice(0, stylesheet.indexOf(':root[data-theme="light"]')),
        light: stylesheet.slice(stylesheet.indexOf(':root[data-theme="light"]'),
          stylesheet.indexOf('* { box-sizing')),
      };
      // The terminal is painted by a canvas that brings its own colours, so
      // only the surfaces that actually carry HTML text are checked.
      const textSurfaces = ['--surface', '--surface-raised', '--code-bg', '--surface-input'];
      const unreadable = [];
      for (const [theme, block] of Object.entries(themes)) {
        for (const surface of textSurfaces) {
          for (const ink of ['--text', '--muted', '--subtle']) {
            const fg = valueOf(ink, block);
            const bg = valueOf(surface, block);
            if (!fg || !bg) continue;
            if (contrast(fg, bg) < 4.5) unreadable.push(`${theme}: ${ink} on ${surface}`);
          }
        }
      }
      check('body and placeholder text clear 4.5:1 on every surface',
        unreadable.length === 0, unreadable.join(', '));
    }

    // And the behaviour the stylesheet exists for: a click opens the panel.
    const button = doc.querySelector('[data-toggle-menu="localMenu"]');
    const menu = doc.getElementById('localMenu');
    button.click();
    check('clicking a menu opens its panel',
      menu.parentElement.classList.contains('open'), menu.parentElement.className);
    button.click();
    check('clicking again closes it',
      !menu.parentElement.classList.contains('open'), menu.parentElement.className);
  }

  // ---- Synchronized browsing ------------------------------------------
  // The boot stub answers every list call with one fixed response, which
  // cannot show navigation; switch to a path-aware stub for this section.
  const LOCAL_DIRS = Object.assign(mockState.LOCAL_DIRS, {
    '/tmp/slowlocal': LOCAL_ENTRIES,
    '/tmp/slowlocal/sub': [
      { name: 'inner.txt', size: 3, is_dir: false, date: 'Oct 13 08:00',
        permissions: '-rw-r--r--' }
    ],
    // What a listing looks like when the backend could not describe every
    // entry: the page has to draw the ones it can and must not throw.
    '/tmp/slowlocal/partial': [
      null,
      1,
      { name: 'keep.txt', size: 3, is_dir: false, date: 'Oct 13 08:00',
        permissions: '-rw-r--r--' }
    ]
  });
  const REMOTE_DIRS = Object.assign(mockState.REMOTE_DIRS, {
    '/tmp/slowremote': REMOTE_ENTRIES,
    '/tmp/slowremote/sub': [
      { name: 'inner-remote.txt', size: 4, is_dir: false, date: 'Oct 13 08:01',
        permissions: '-rw-r--r--' }
    ]
    // Deliberately no '/tmp/slowremote/testdir' -> '/tmp/slowlocal/testdir'
    // mapping: 'testdir' exists only on the remote side.
  });
  const browseCalls: string[] = [];
  // The page caches the transport it built at boot, so the new browser-phase
  // answers are reached by replacing the bridge method the transport holds,
  // not by installing a second `__TAURI_INTERNALS__`.
  window.__TAURI_INTERNALS__.invoke = async (_cmd: string, args: InvokeArgs) => invoke(args.envelope);
  const invoke = (envelope: JsonBody) => {
    const options: StubRequest = { method: String(envelope.method || 'GET').toUpperCase() };
    if (envelope.body && Object.keys(envelope.body).length) {
      options.body = JSON.stringify(envelope.body);
    }
    const url = String(envelope.path);
    const raw = url;
    const parts = raw.split('?');
    const path = parts[0];
    calls.push({ path: path, url: url, options: options as StubCall['options'] });
    browseCalls.push(raw);
    if (path === '/api/tabs/open' && mockState.delayedTabOpen) return mockState.delayedTabOpen;
    const params = new URLSearchParams(parts[1] || '');
    if (path === '/api/local/list' || path === '/api/remote/list') {
      const isLocal = path === '/api/local/list';
      const dir = params.get('path') ||
        (isLocal ? '/tmp/slowlocal' : '/tmp/slowremote');
      const table = isLocal ? LOCAL_DIRS : REMOTE_DIRS;
      const body = table[dir] ?
        { success: true, path: dir, entries: table[dir] } :
        { success: false, error: 'No such directory: ' + dir };
      return Promise.resolve({ status: 200, payload: body });
    }
    if (path === '/api/custom-commands') {
      return Promise.resolve(
        { status: 200, payload: customCommandsBody(options) });
    }
    if (path === '/api/preferences') {
      return Promise.resolve(
        { status: 200, payload: preferencesBody(options) });
    }
    if (path === '/api/cleanup') {
      return Promise.resolve(
        { status: 200, payload: cleanupBody(options) });
    }
    if (path === '/api/remote/properties') {
      return Promise.resolve(
        { status: 200, payload: propertiesBody(options) });
    }
    if (path === '/api/remote/chmod') {
      return Promise.resolve(
        { status: 200, payload: { success: true, changed: 1, results: [], error: '' } });
    }
    if (path === '/api/remote/transfer') {
      return Promise.resolve(
        { status: 200, payload: { success: true,
          tasks: [{ id: 9, direction: 'copy', status: 'Queued' }] } });
    }
    if (path === '/api/bookmarks') {
      const stored = responses['/api/bookmarks'].bookmarks;
      const body = { success: true,
        bookmarks: params.has('side') ? stored[params.get('side')!] : stored };
      return Promise.resolve({ status: 200, payload: body });
    }
    if (path === '/api/session/url' && (options.method || 'GET').toUpperCase() === 'GET') {
      if (responses['/api/session/url']) {
        return Promise.resolve({ status: 200, payload: responses['/api/session/url'] });
      }
      const include = params.get('password') === '1';
      const mockUrl = include
        ? 'sftp://user:secret%20word@127.0.0.1:2222/tmp/slowremote/'
        : 'sftp://user@127.0.0.1:2222/tmp/slowremote/';
      const body = { success: true,
        url: mockUrl,
        open_command: 'open sftp://user@127.0.0.1:2222/tmp/slowremote/',
        script_snippet: 'open "' + mockUrl + '"\ncd "/tmp/slowremote"',
        openssh_command: "sftp -P 2222 user@127.0.0.1:'/tmp/slowremote'",
        path: '/tmp/slowremote', include_password: include,
        has_password: true, protocol: 'sftp', host: '127.0.0.1' };
      return Promise.resolve({ status: 200, payload: body });
    }
    if (path === '/api/sessions/import' &&
        (options.method || 'GET').toUpperCase() === 'POST') {
      let request: JsonBody = {};
      try { request = JSON.parse(options.body || '{}'); } catch (error) {}
      const body = { success: true, source: request.source,
        path: '/home/user/.ssh/config', imported: request.names || [],
        skipped: [], sessions: (responses['/api/sessions'] || {}).sessions || [] };
      return Promise.resolve({ status: 200, payload: body });
    }
    const vaultBody = vaultBackupBody(path, options);
    if (vaultBody !== undefined) {
      return Promise.resolve({ status: 200, payload: vaultBody });
    }
    const logicBody = commanderLogicBody(path, options);
    if (logicBody !== undefined) {
      return Promise.resolve({ status: 200, payload: logicBody });
    }
    const body = responses[path];
    if (body === undefined) {
      return Promise.resolve(
        { status: 200, payload: { success: true } });
    }
    return Promise.resolve({ status: 200, payload: body });
  };
  const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

  window.toggleSyncBrowse();
  check('synchronized browsing lights up when toggled',
    doc.getElementById('syncBrowseBtn').className.indexOf('active') >= 0,
    doc.getElementById('syncBrowseBtn').className);
  doc.getElementById('localFileList').children[1].dispatchEvent(new window.MouseEvent('dblclick', { bubbles: true }));
  await wait(80);
  check('entering sub locally moved the local pane',
    value('localPathInput') === '/tmp/slowlocal/sub', value('localPathInput'));
  check('the remote pane followed into its own sub',
    value('remotePathInput') === '/tmp/slowremote/sub', value('remotePathInput'));
  check('the follow asked for the counterpart path',
    browseCalls.some(url =>
      url.indexOf('path=' + encodeURIComponent('/tmp/slowremote/sub')) >= 0),
    browseCalls.slice(-4).join(' | '));
  check('the counterpane lists the sub contents',
    text('remoteFileList').indexOf('inner-remote.txt') >= 0,
    text('remoteFileList'));

  await window.goUp('local');
  await wait(80);
  check('going up carries the pair back to the roots',
    value('localPathInput') === '/tmp/slowlocal' &&
    value('remotePathInput') === '/tmp/slowremote',
    value('localPathInput') + ' / ' + value('remotePathInput'));

  // A directory the other side does not have: neither pane moves.
  await window.openEntry('remote',
    REMOTE_ENTRIES.find(entry => entry.name === 'testdir'));
  await wait(80);
  check('a missing counterpart leaves both panes alone',
    value('localPathInput') === '/tmp/slowlocal' &&
    value('remotePathInput') === '/tmp/slowremote',
    value('localPathInput') + ' / ' + value('remotePathInput'));

  window.toggleSyncBrowse();
  check('toggling synchronized browsing off',
    doc.getElementById('syncBrowseBtn').className.indexOf('active') < 0,
    doc.getElementById('syncBrowseBtn').className);
  doc.getElementById('localFileList').children[1].dispatchEvent(new window.MouseEvent('dblclick', { bubbles: true }));
  await wait(80);
  check('with it off the other pane stays put',
    value('localPathInput') === '/tmp/slowlocal/sub' &&
    value('remotePathInput') === '/tmp/slowremote',
    value('localPathInput') + ' / ' + value('remotePathInput'));
  await window.goUp('local');
  await wait(80);

};

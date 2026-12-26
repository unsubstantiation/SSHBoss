import type { SafLimitedAction } from '#core';
import type { ClientHarness, InvokeArgs, JsonBody } from './harness.ts';

export default async function runSuite(ctx: ClientHarness) {
  const {
    themeCss,
    responses,
    calls, confirmMessages,
    mockState, window, wait,
    check, text, errorLog, lastLogLine, countIn, value,
    doc,
  } = ctx;
  const { LOCAL_DIRS, REMOTE_DIRS } = mockState;
  /* Payload shapes. The backend is the only source of these objects, so a
   * field that is missing or of the wrong type has to be survivable: each
   * of these used to throw out of a render or a poll, which left the page
   * silently stale - no tabs, no queue, no logs - with the error only in
   * the browser console. */
  check('a message that is not a string is translated to nothing',
    window.t(undefined) === '' && window.t(null) === '');

  const savedStatus = responses['/api/status'];
  responses['/api/status'] = { tabs: { not: 'a list' }, active_tab: 1 };
  await window.refreshStatus();
  check('a status answer whose tabs are not a list draws no rows',
    doc.getElementById('tabStrip').children.length === 0,
    String(doc.getElementById('tabStrip').children.length));

  responses['/api/status'] = { tabs: [null, 1, { id: 1, name: 'kept' }],
    active_tab: 1 };
  await window.refreshStatus();
  check('a status answer with unusable tab entries keeps the usable one',
    doc.getElementById('tabStrip').children.length === 1 &&
      text('tabStrip').includes('kept'),
    text('tabStrip'));

  responses['/api/status'] = savedStatus;
  await window.refreshStatus();
  check('the tab strip comes back when the answer does',
    doc.getElementById('tabStrip').children.length === savedStatus.tabs.length,
    String(doc.getElementById('tabStrip').children.length));

  /* A request that got no answer is not a status. The transport hands back
   * `{success:false, error}` for one, and drawing that emptied the tab strip
   * and put "Disconnected" on the badge - a backend that could not be reached
   * is not a server that went away, and this is asked on a timer and whenever
   * the window is looked at again. */
  responses['/api/status'] = { success: false, error: 'Cannot reach the SSHBoss backend.' };
  await window.refreshStatus();
  check('a status answer that failed the request leaves the tabs it last drew',
    doc.getElementById('tabStrip').children.length === savedStatus.tabs.length,
    String(doc.getElementById('tabStrip').children.length));
  responses['/api/status'] = savedStatus;
  await window.refreshStatus();

  /* A session can end while this window is not the one being looked at: on a
   * desktop the shell that says so runs in a window of its own. The status is
   * asked again when this window is looked at again instead of only by the
   * fifteen-second poll, so the badge has caught up by the time the panes are
   * being used. */
  {
    const statuses = () => calls.filter(call => call.path === '/api/status').length;
    const before = statuses();
    window.dispatchEvent(new window.Event('focus'));
    await new Promise(resolve => setTimeout(resolve, 40));
    check('looking at the window again asks what became of its tabs',
      statuses() > before, 'status calls before=' + before + ' after=' + statuses());
  }

  // Late replies must not replace the newest navigation.
  {
    const transport = window.SSHBossTransport;
    const original = transport.request;
    let release!: () => void;
    transport.request = async function(method: string, url: string, body: unknown) {
      if (url.includes('path=' + encodeURIComponent('/race/slow'))) {
        return await new Promise(resolve => { release = () => resolve({ success: true, path: '/race/slow', entries: [{name:'old', is_dir:false}] }); });
      }
      if (url.includes('path=' + encodeURIComponent('/race/new'))) {
        return { success: true, path: '/race/new', entries: [{name:'new', is_dir:false}] };
      }
      return original.call(this, method, url, body);
    };
    const first = window.loadLocal('/race/slow');
    await wait(10);
    const second = window.loadLocal('/race/new');
    check('pending pane navigation does not leave rows selectable', doc.getElementById('localFileList').children.length === 0);
    release(); await first; await second;
    check('a stale listing cannot replace a newer navigation', value('localPathInput') === '/race/new' && text('localFileList').includes('new') && !text('localFileList').includes('old'));
    transport.request = original;
    await window.loadLocal('/tmp/slowlocal');
  }

  await window.loadLocal('/tmp/slowlocal/partial');
  check('a listing with unusable entries still shows the usable ones',
    text('localFileList').includes('keep.txt') &&
      doc.getElementById('localFileList').children.length === 1,
    text('localFileList'));
  await window.loadLocal('/tmp/slowlocal');
  check('the local pane comes back to the whole directory',
    text('localFileList').includes('a.txt'), text('localFileList'));

  const savedTransfers = responses['/api/transfers'];
  responses['/api/transfers'] = { transfers: [null, { id: 1 },
    { id: 2, direction: 'copy', status: 'Running' }], paused: false };
  await window.refreshQueue();
  check('a task with no direction or status does not empty the queue',
    doc.getElementById('queueList').children.length === 2,
    String(doc.getElementById('queueList').children.length));
  // IDs and numeric fields are normally service-generated. A malformed IPC
  // response must not turn them into HTML or executable event handlers.
  responses['/api/transfers'] = { paused: false, transfers: [
    { id: '1)\" autofocus onfocus=\"window.__queuePwned=1', status: 'Queued', direction: 'download' },
    { id: 7, status: 'Running', direction: '<img src=x onerror=alert(1)>', source: '<svg/onload=alert(1)>',
      destination: 'normal', bytes_total: 100, bytes_done: '<img src=x>', percent: '0\" onmouseover=\"window.__queuePwned=1' },
    { id: 8, status: 'Running', direction: 'download', bytes_total: 100, bytes_done: 100, percent: 300 }
  ] };
  await window.refreshQueue();
  const safeQueue = doc.getElementById('queueList');
  check('queue rejects invalid identifiers and treats malformed fields as inert text',
    safeQueue.children.length === 2 && !safeQueue.querySelector('img,svg,[onmouseover],[autofocus]') &&
      safeQueue.textContent.includes('<img src=x onerror=alert(1)>') &&
      safeQueue.querySelector('.progress-bar').style.width === '0%', safeQueue.innerHTML);
  check('queue progress is clamped to the range zero to one hundred',
    safeQueue.querySelectorAll('.progress-bar')[1].style.width === '100%');
  responses['/api/transfers'] = { paused: false, transfers: [
    { id: 21, status: 'Completed', direction: 'upload', cleanup_error: 'cleanup <img src=x> failed', retryable: false },
    { id: 22, status: 'Cancelled', direction: 'upload', error: 'cancelled', cleanup_error: 'partial cleanup', retryable: false },
    { id: 23, status: 'Failed', direction: 'upload', error: 'network failure', retryable: true }
  ] };
  await window.refreshQueue();
  const cleanupRows = doc.querySelectorAll('#queueList tr');
  check('completed transfer remains completed and visibly reports inert cleanup error',
    cleanupRows[0].textContent.includes('Completed') && cleanupRows[0].textContent.includes('cleanup <img src=x> failed') &&
    !cleanupRows[0].querySelector('img') && !cleanupRows[0].textContent.includes('Retry'));
  check('partially cleaned cancellation cannot retry, but failed transfer can',
    !cleanupRows[1].querySelector('button') && cleanupRows[1].textContent.includes('cancelled') &&
    cleanupRows[2].textContent.includes('network failure') && cleanupRows[2].textContent.includes('Retry'));
  responses['/api/transfers'] = { paused: false, transfers: [
    { id: 31, status: 'Failed', direction: 'upload', retryable: false, retry_blocked_reason: 'cleanup_started', error: 'original failure', cleanup_error: 'original cleanup failure' },
    { id: 32, status: 'Cancelled', direction: 'upload', retryable: false, retry_blocked_reason: 'staging_unavailable' },
    { id: 33, status: 'Failed', direction: 'download', retryable: false, retry_blocked_reason: '<img src=x onerror=alert(1)>' },
    { id: 34, status: 'Failed', direction: 'download', retryable: false },
    { id: 35, status: 'Failed', direction: 'upload', retryable: true, retry_blocked_reason: 'cleanup_started' },
    { id: 36, status: 'Failed', direction: 'download', retryable: true },
    { id: 37, status: 'Running', direction: 'upload', retryable: false, retry_blocked_reason: 'task_not_failed_or_cancelled' }
  ] };
  await window.refreshQueue();
  const blockedRows = doc.querySelectorAll('#queueList tr');
  check('blocked retries explain cleanup and unavailable staging without replacing errors',
    blockedRows[0].querySelector('.queue-retry-blocked').textContent.includes('staging cleanup has started') &&
    blockedRows[0].textContent.includes('original failure') && blockedRows[0].textContent.includes('original cleanup failure') &&
    blockedRows[1].querySelector('.queue-retry-blocked').textContent.includes('staged upload data is unavailable') &&
    !blockedRows[0].querySelector('button') && !blockedRows[1].querySelector('button'));
  check('unknown or missing blocker codes get inert generic help',
    blockedRows[2].querySelector('.queue-retry-blocked').textContent === 'Retry is unavailable for this task.' &&
    blockedRows[3].querySelector('.queue-retry-blocked').textContent === 'Retry is unavailable for this task.' &&
    !blockedRows[2].querySelector('img') && !blockedRows[2].textContent.includes('onerror'));
  check('eligible retries remain available and active lifecycle blockers stay quiet',
    blockedRows[4].textContent.includes('Retry') && !blockedRows[4].querySelector('.queue-retry-blocked') &&
    blockedRows[5].textContent.includes('Retry') && !blockedRows[5].querySelector('.queue-retry-blocked') &&
    !blockedRows[6].querySelector('.queue-retry-blocked'));
  responses['/api/transfers'] = { paused: false, transfers: [
    { id: 41, status: 'Failed', direction: 'upload', retryable: false, retry_blocked_reason: 'captured_upload_requires_review', upload_publication_state: 'unknown' },
    { id: 42, status: 'Completed', direction: 'upload', retryable: false, upload_publication_state: 'destination_verified' },
    { id: 43, status: 'Failed', direction: 'upload', retryable: false, upload_publication_state: '<img src=x onerror=alert(1)>' }
  ] };
  await window.refreshQueue();
  const publicationRows = doc.querySelectorAll('#queueList tr');
  check('unknown captured publication is explained without a destructive retry action',
    publicationRows[0].textContent.includes('Upload outcome unknown') &&
    publicationRows[0].textContent.includes('cannot be retried automatically') &&
    !publicationRows[0].querySelector('button'));
  check('matching bytes do not imply publication ownership and unrecognized states are inert',
    publicationRows[1].textContent.includes('publication ownership is not established') &&
    !publicationRows[2].querySelector('.queue-publication-state,img') &&
    !publicationRows[2].textContent.includes('onerror'));
  responses['/api/transfers'] = savedTransfers;
  await window.refreshQueue();

  // Interactive conflicts are retained by the service as operation-scoped
  // pending decisions, so the page must not answer them with a synchronous
  // prompt: it lists them in the queue panel and posts the decision for that
  // one operation.
  {
    const pendingTransfer = responses['/api/transfers'];
    responses['/api/transfers'] = Object.assign({}, savedTransfers, {
      pending_conflicts: [{
        operation_id: 'conflict-0123456789abcdef0123456789abcdef',
        tab_id: 1, direction: 'upload', conflicts: ['dup.txt'], can_rename: false
      }]
    });
    await window.refreshQueue();
    const pendingPanel = doc.getElementById('pendingConflictList');
    const pendingButtons = Array.from(pendingPanel.querySelectorAll('button')).map(button => button.textContent);
    check('a pending conflict is listed with its names and decision buttons',
      pendingPanel.textContent.includes('dup.txt') &&
      pendingButtons.includes('Overwrite') && pendingButtons.includes('Skip') &&
      pendingButtons.includes('Cancel') && !pendingButtons.includes('Rename'),
      pendingPanel.textContent);
    const decisionPosts: JsonBody[] = [];
    const originalInvoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      const envelope = args && args.envelope;
      if (envelope && envelope.path === '/api/transfer/conflict-decision') {
        decisionPosts.push(envelope.body);
        responses['/api/transfers'] = savedTransfers;
        return { status: 200, payload: { success: true, queued: 1 } };
      }
      return originalInvoke(cmd, args);
    };
    const overwriteButton = Array.from(pendingPanel.querySelectorAll('button'))
      .find(button => button.textContent === 'Overwrite')!;
    overwriteButton.click();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('choosing Overwrite posts one operation-scoped decision and clears the entry',
      decisionPosts.length === 1 &&
      decisionPosts[0].operation_id === 'conflict-0123456789abcdef0123456789abcdef' &&
      decisionPosts[0].decision === 'overwrite' &&
      doc.getElementById('pendingConflictList').children.length === 0,
      JSON.stringify(decisionPosts));
    window.__TAURI_INTERNALS__.invoke = originalInvoke;
    responses['/api/transfers'] = pendingTransfer;
    await window.refreshQueue();

    // The queue tab caption is visible while another dock tab is selected, so
    // it counts the decisions waiting for an answer.
    responses['/api/transfers'] = Object.assign({}, savedTransfers, {
      pending_conflicts: [
        { operation_id: 'conflict-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', tab_id: 1, direction: 'upload', conflicts: ['a.txt'], can_rename: true },
        { operation_id: 'conflict-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', tab_id: 1, direction: 'upload', conflicts: ['b.txt'], can_rename: true }
      ]
    });
    await window.refreshQueue();
    check('the queue tab counts pending overwrite decisions',
      /to decide/.test(text('tabQueueBtn')) && text('tabQueueBtn').includes('2') &&
      doc.getElementById('pendingConflictList').children.length === 2,
      text('tabQueueBtn'));
    // "Cancel all" abandons retained decisions as well as queued work; a
    // decision left behind would keep offering an overwrite nobody wants.
    const cancelPosts: JsonBody[] = [];
    const originalCancelInvoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      const envelope = args && args.envelope;
      if (envelope && envelope.path === '/api/transfer/conflict-decision') {
        cancelPosts.push(envelope.body);
        return { status: 200, payload: { success: true, cancelled: true } };
      }
      return originalCancelInvoke(cmd, args);
    };
    responses['/api/transfers'] = savedTransfers;
    await window.cancelAllTasks();
    check('Cancel all abandons every pending conflict decision',
      cancelPosts.length === 2 &&
      cancelPosts.every(body => body.decision === 'cancel') &&
      cancelPosts.map(body => body.operation_id).sort().join() ===
        'conflict-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,conflict-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      JSON.stringify(cancelPosts));
    window.__TAURI_INTERNALS__.invoke = originalCancelInvoke;
    responses['/api/transfers'] = pendingTransfer;
    await window.refreshQueue();
    check('the queue tab drops the pending count once decisions are gone',
      text('tabQueueBtn') === 'Transfer Queue (2)', text('tabQueueBtn'));
  }

  // A transfer the service answers with a retained decision never triggers the
  // synchronous overwrite prompt or a retry that decides on the user's behalf.
  {
    const uploadBodies: JsonBody[] = [];
    const originalInvoke = window.__TAURI_INTERNALS__.invoke;
    const confirmsBefore = confirmMessages.length;
    const prevConfirmResult = mockState.confirmResult;
    mockState.confirmResult = true;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      const envelope = args && args.envelope;
      if (envelope && envelope.path === '/api/transfer/upload') {
        uploadBodies.push(envelope.body);
        return { status: 202, payload: { success: true,
          pending_conflict_operation: 'conflict-feedfacefeedfacefeedfacefeedface',
          conflicts: ['a.txt'], conflict_versions: { 'a.txt': '"v1"' } } };
      }
      return originalInvoke(cmd, args);
    };
    await window.transfer('upload', ['a.txt']);
    check('a retained conflict decision is not prompted for or retried automatically',
      uploadBodies.length === 1 && !uploadBodies[0].overwrite &&
      confirmMessages.length === confirmsBefore &&
      text('toast').includes('Waiting for overwrite decision'),
      JSON.stringify(uploadBodies));
    mockState.confirmResult = prevConfirmResult;
    window.__TAURI_INTERNALS__.invoke = originalInvoke;
  }

  {
    const pageState = window.eval('state');
    const savedTabs = pageState.tabs;
    const savedActive = pageState.activeTab;
    const savedConfirm = mockState.confirmResult;
    pageState.tabs = [{ id: 77, connected: true, is_local: false }];
    pageState.activeTab = 77;
    const identity = 'a'.repeat(64);
    responses['/api/uploads/recovery/list'] = { records: [
      { identity, destination: '<img src=x onerror=alert(1)>', state: 'unknown', can_reconcile: true, can_retire: true },
      { identity: 'b'.repeat(64), destination: '/verified', state: 'destination_verified', can_retire: true },
      { identity: 'c'.repeat(64), destination: '/unavailable', state: '__proto__', can_reconcile: true },
      { identity: '<svg>', destination: 'invalid', state: 'unknown', can_reconcile: true }
    ] };
    responses['/api/uploads/recovery/reconcile'] = { success: true };
    responses['/api/uploads/recovery/retire'] = { success: true };
    const before = calls.length;
    await window.inspectRetainedUploads();
    const panel = doc.getElementById('uploadRecoveryList');
    check('retained uploads display inert destinations and only state-appropriate actions',
      panel.children.length === 3 && !panel.querySelector('img,svg') &&
      panel.textContent.includes('<img src=x onerror=alert(1)>') &&
      panel.children[0].querySelectorAll('button').length === 1 &&
      panel.children[1].textContent.includes('publication ownership is not established') &&
      !panel.children[2].querySelector('button'));
    check('listing retained uploads never publishes, reconciles or retires automatically',
      calls.slice(before).filter(call => /uploads\/recovery\/(reconcile|retire)/.test(call.path)).length === 0);
    const button = panel.children[0].querySelector('button');
    mockState.confirmResult = false;
    button.click();
    check('declining reconciliation sends no action',
      calls.slice(before).filter(call => call.path === '/api/uploads/recovery/reconcile').length === 0);
    mockState.confirmResult = true;
    button.click();
    await wait(20);
    const action = calls.slice(before).find(call => call.path === '/api/uploads/recovery/reconcile');
    const body = action && JSON.parse(action.options.body);
    check('confirmed reconciliation sends exact record identity and originating tab',
      body && body.identity === identity && body.tab === 77 && body.confirm === true);
    pageState.tabs = savedTabs;
    pageState.activeTab = savedActive;
    mockState.confirmResult = savedConfirm;
    for (const action of ['list', 'reconcile', 'retire']) delete responses['/api/uploads/recovery/' + action];
    panel.textContent = '';
  }

  // A remote listing is untrusted server output: the name, symlink target, date
  // and permission strings all come from the peer, so none of them may become
  // markup or an event handler in the pane.
  REMOTE_DIRS['/tmp/hostile-remote'] = [
    { name: '<img src=x onerror=alert(1)>.txt', size: 10, is_dir: false,
      date: '<svg/onload=alert(1)>', permissions: '-rw-" onmouseover="window.__remotePwned=1' },
    { name: 'link\'" onfocus=window.__remotePwned=1', size: 0, is_dir: false, is_symlink: true,
      date: 'Oct 13 07:07', permissions: 'lrwxrwxrwx',
      link_target: '"><script>window.__remotePwned=1</script>' },
    { name: 'normal.txt', size: 5, is_dir: false, date: 'Oct 13 07:09', permissions: '-rw-r--r--' }
  ];
  await window.loadRemote('/tmp/hostile-remote');
  const hostileRemote = doc.getElementById('remoteFileList');
  check('a hostile server listing renders as inert pane text',
    hostileRemote.children.length === 3 &&
      !hostileRemote.querySelector('img,svg,script,[onmouseover],[onfocus],[onerror]') &&
      hostileRemote.textContent.includes('<img src=x onerror=alert(1)>.txt') &&
      hostileRemote.textContent.includes('<script>window.__remotePwned=1</script>') &&
      !window.__remotePwned, hostileRemote.innerHTML);
  check('selection still addresses the entry by the name the server sent',
    hostileRemote.children[0].dataset.name === '<img src=x onerror=alert(1)>.txt',
    hostileRemote.children[0].dataset.name);
  delete REMOTE_DIRS['/tmp/hostile-remote'];
  await window.loadRemote('/tmp/slowremote');

  const savedLogs = responses['/api/logs'];
  // The panel holds the page's own entries too, so the backend's answer is
  // counted against a fetch that returned nothing usable at all.
  responses['/api/logs'] = { logs: [] };
  await window.refreshLogs();
  const ownEntries = doc.getElementById('logOutput').children.length;
  responses['/api/logs'] = { logs: [null, { level: 'error', text: 'kept line' }] };
  await window.refreshLogs();
  check('a log answer with an unusable entry keeps the usable one',
    doc.getElementById('logOutput').children.length === ownEntries + 1 &&
      text('logOutput').includes('kept line'),
    text('logOutput'));
  // Logs are selectable across refreshes, and right-click copies either the
  // selected text or the clicked entry without exposing HTML as markup.
  window.switchTab('log');
  responses['/api/logs'] = { logs: [
    { time: '12:34:56', level: 'info', text: 'first <entry> here' },
    { time: '12:34:57', level: 'error', text: 'second entry' }
  ] };
  await window.refreshLogs();
  const logOutput = doc.getElementById('logOutput');
  const logScroller = doc.getElementById('tabLog');
  const contextMenu = doc.getElementById('logContextMenu');
  const firstLog = logOutput.querySelector('.log-line');
  const firstText = firstLog.lastElementChild.firstChild!;
  const selection = window.getSelection()!;
  const range = doc.createRange();
  range.setStart(firstText, 0); range.setEnd(firstText, 5);
  firstLog.dispatchEvent(new window.MouseEvent('mousedown', { bubbles: true, button: 0 }));
  responses['/api/logs'].logs.push({ time: '12:34:58', level: 'info', text: 'new entry' });
  await window.refreshLogs();
  check('a refresh does not replace logs while a text drag is starting', logOutput.firstElementChild === firstLog);
  selection.removeAllRanges(); selection.addRange(range);
  doc.dispatchEvent(new window.MouseEvent('mouseup', { bubbles: true, button: 0 }));
  await window.refreshLogs();
  check('a selected log survives a refresh until selection is cleared',
    logOutput.firstElementChild === firstLog && selection.toString() === 'first' && !text('logOutput').includes('new entry'));
  check('logs explicitly enable mouse text selection', /#logOutput\s*\{[^}]*user-select:\s*text/.test(themeCss));

  const clipboardDescriptor = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
  const copiedLogs: string[] = [];
  Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async (value: string) => copiedLogs.push(value) } });
  firstLog.dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 20, clientY: 30 }));
  check('right-click offers Copy for log text', !contextMenu.hidden && contextMenu.textContent.includes('Copy'));
  await window.copyLogContext();
  check('right-click on selected log text copies the selection', copiedLogs.pop() === 'first');
  const across = doc.createRange();
  across.setStart(firstText, 0);
  across.setEnd(logOutput.children[1].lastElementChild.firstChild!, 6);
  selection.removeAllRanges(); selection.addRange(across);
  const acrossText = selection.toString();
  logOutput.children[1].dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  await window.copyLogContext();
  check('a selection spanning log entries is copied intact', acrossText.includes('first') && acrossText.includes('second') && copiedLogs.pop() === acrossText);
  selection.removeAllRanges(); selection.addRange(range);
  // Some native WebViews do not expose navigator.clipboard: the fallback must
  // check execCommand's return value and leave the user's selection intact.
  Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  const savedExecCommand = doc.execCommand;
  let fallbackText = '';
  doc.execCommand = command => {
    if (command !== 'copy') return false;
    fallbackText = doc.activeElement.value;
    return true;
  };
  firstLog.dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  await window.copyLogContext();
  check('clipboard fallback copies and preserves the log selection', fallbackText === 'first' && selection.toString() === 'first', JSON.stringify({ fallbackText, selected: selection.toString(), rangeCount: selection.rangeCount }));
  doc.execCommand = savedExecCommand;
  Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async (value: string) => copiedLogs.push(value) } });
  logOutput.children[1].dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  await window.copyLogContext();
  check('right-click on a different log copies its timestamp and complete message', copiedLogs.pop() === '12:34:57 second entry');
  firstLog.dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  contextMenu.querySelector('button').dispatchEvent(new window.KeyboardEvent('keydown', { bubbles: true, key: 'Escape' }));
  check('Escape dismisses the log context menu', contextMenu.hidden);
  Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  doc.execCommand = () => false;
  firstLog.dispatchEvent(new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  await window.copyLogContext();
  doc.execCommand = savedExecCommand;
  selection.removeAllRanges();
  doc.dispatchEvent(new window.Event('selectionchange'));
  check('the latest logs appear after the selection is cleared', text('logOutput').includes('new entry'));
  check('clipboard failure is reported instead of claiming success', text('logOutput').includes('Copy failed — select the log text and copy it manually.'));
  // Touch long-press on Android must NOT preventDefault or steal focus with #logContextMenu,
  // so native draggable teardrop selection handles stay adjustable.
  {
    const freshFirstLog = logOutput.querySelector('.log-line');
    const freshRange = doc.createRange();
    freshRange.setStart(freshFirstLog.lastElementChild.firstChild!, 0);
    freshRange.setEnd(freshFirstLog.lastElementChild.firstChild!, 5);
    selection.removeAllRanges();
    selection.addRange(freshRange);
    freshFirstLog.dispatchEvent(new window.Event('touchstart', { bubbles: true }));
    const touchCtx = new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 20, clientY: 30 });
    freshFirstLog.dispatchEvent(touchCtx);
    doc.dispatchEvent(new window.Event('touchend', { bubbles: true }));
    check('touch long-press on log leaves native selection handles unblocked',
      touchCtx.defaultPrevented === false && contextMenu.hidden === true && selection.toString() === 'first');
    selection.removeAllRanges();
    doc.dispatchEvent(new window.Event('selectionchange'));
  }
  Object.defineProperty(logScroller, 'scrollHeight', { configurable: true, value: 1000 });
  Object.defineProperty(logScroller, 'clientHeight', { configurable: true, value: 100 });
  logScroller.scrollTop = 20;
  await window.refreshLogs();
  check('refresh keeps the scroll position when reading older logs', logScroller.scrollTop === 20);
  Reflect.deleteProperty(logScroller, 'scrollHeight'); Reflect.deleteProperty(logScroller, 'clientHeight');
  if (clipboardDescriptor) Object.defineProperty(window.navigator, 'clipboard', clipboardDescriptor);
  else Reflect.deleteProperty(window.navigator, 'clipboard');
  responses['/api/logs'] = savedLogs;
  await window.refreshLogs();

  // ---- Errors are log entries, not popups -------------------------------
  /* A failure used to be a toast: gone after four seconds, and nothing to read
   * back for anyone who was not looking at that moment. Every failure the page
   * reports goes through toast(message, true), so the backend is made
   * unreachable here - the one failure that reaches every caller - and the
   * message has to end up in the Logs panel with the popup left alone. */
  const logTab = doc.getElementById('tabLogBtn');
  const popup = doc.getElementById('toast');
  const realRequest = window.SSHBossTransport.request;
  const unreachable = 'Cannot reach the SSHBoss backend';
  popup.textContent = '';
  popup.className = 'toast';
  // The checks before this one logged refusals of their own. Opening the
  // panel clears that count, so the one this block causes can be counted.
  window.switchTab('log');
  await window.refreshLogs();
  window.switchTab('queue');
  window.SSHBossTransport.request = async () => { throw new Error('the stub backend is not there'); };
  await window.refreshQueue();
  check('an error is written into the Logs panel instead of a popup',
    countIn(errorLog(), unreachable) === 1 &&
      lastLogLine().includes('the stub backend is not there') &&
      !text('toast').includes(unreachable),
    errorLog() + ' | popup=' + text('toast'));
  check('the Logs tab counts an error that arrived behind another panel',
    logTab.getAttribute('data-count') === '1', String(logTab.getAttribute('data-count')));
  /* The queue is polled every two seconds and the log every four, so an
   * unreachable backend fails again on a timer. The repeat replaces its own
   * entry: a panel full of one sentence is not a log. */
  await window.refreshQueue();
  await window.refreshLogs();
  check('a repeating error replaces its own entry instead of stacking up',
    countIn(errorLog(), unreachable) === 1 && logTab.getAttribute('data-count') === '1',
    countIn(errorLog(), unreachable) + ' | ' + logTab.getAttribute('data-count'));
  window.SSHBossTransport.request = realRequest;
  await window.refreshQueue();
  window.switchTab('log');
  await window.refreshLogs();
  check('opening the Logs panel clears the error count',
    logTab.getAttribute('data-count') === null && errorLog().includes(unreachable),
    String(logTab.getAttribute('data-count')));
  // A notice is still a popup: it confirms an action just taken, and there is
  // nothing about it to read back later.
  window.toast('The stub backend renamed the file.');
  check('a notice is still a popup and not a log entry',
    text('toast').includes('The stub backend renamed the file.') &&
      !errorLog().includes('The stub backend renamed the file.'),
    text('toast'));
  popup.textContent = '';
  popup.className = 'toast';

  // ---- Granted Android folders ------------------------------------------
  // A granted folder browses, edits, copies and moves, but cannot sync,
  // watch, transfer to a session, or chmod. The page asks the shared bundle
  // for the reason and offers nothing that could only fail; the backend
  // refuses the same way when called.
  const SAF_DIR = 'content://mock.tree/tree/primary%3ADownload';
  LOCAL_DIRS[SAF_DIR] = [
    { name: 'note.txt', size: 4, is_dir: false, date: 'Oct 13 08:00', permissions: '' }
  ];
  await window.loadLocal(SAF_DIR);
  check('the local pane navigated into the granted folder',
    text('localFileList').includes('note.txt'), text('localFileList'));
  // The harness splices the built scripts into the page for jsdom; the
  // source page has no bundle, so a stub standing in for its contract
  // proves the wiring in both runs.
  let safStubInstalled = false;
  if (!window.SSHBossCore || typeof window.SSHBossCore.safLimitationReason !== 'function') {
    window.SSHBossCore = window.SSHBossCore || {};
    window.SSHBossCore.safLimitationReason = (action, path) =>
      (typeof path === 'string' && path.startsWith('content://') ? 'stub refuses ' + action : null);
    safStubInstalled = true;
  }
  const safReason = (action: SafLimitedAction) => window.SSHBossCore.safLimitationReason(action, SAF_DIR)!;
  const posted = (path: string) => calls.filter(call => call.path === path).length;

  const editsBefore = posted('/api/local/edit');
  await window.openEditor(SAF_DIR + '/document/primary%3ADownload%2Fnote.txt', 'local');
  check('a granted folder offers the editor',
    doc.getElementById('editorModal').className.indexOf('open') >= 0 &&
      posted('/api/local/edit') === editsBefore + 1,
    lastLogLine());
  window.closeModal('editorModal');

  window.openSynchronize();
  check('a granted folder is offered synchronization',
    doc.getElementById('syncModal').className.indexOf('open') >= 0,
    lastLogLine());
  window.closeModal('syncModal');

  window.openKeepUpToDate();
  check('a granted folder is offered keep-up-to-date',
    doc.getElementById('keepUpToDateModal').className.indexOf('open') >= 0,
    lastLogLine());
  window.closeModal('keepUpToDateModal');

  window.focusPane('local');
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  const safUploadsBefore = posted('/api/transfer/upload');
  await window.transfer('upload');
  check('a granted folder is offered transfers',
    posted('/api/transfer/upload') === safUploadsBefore + 1,
    lastLogLine());

  const confirmsBefore = confirmMessages.length;
  const movesBefore = posted('/api/transfer/move');
  await window.moveToOtherPane();
  check('a granted folder refuses unsafe moves without an approval prompt',
    confirmMessages.length === confirmsBefore &&
      posted('/api/transfer/move') === movesBefore && lastLogLine().includes('copy the item'),
    lastLogLine());

  const chmodsBefore = posted('/api/local/chmod');
  await window.permissionsPrompt('local');
  check('a granted folder is not offered chmod',
    lastLogLine().includes(safReason('permissions')) &&
      posted('/api/local/chmod') === chmodsBefore,
    lastLogLine());

  await window.openProperties();
  check('properties on a granted folder explain the missing rights editor',
    doc.getElementById('propertiesModal').className.indexOf('open') >= 0 &&
      !doc.getElementById('propertiesMode') &&
      text('propertiesBody').includes(safReason('permissions')),
    text('propertiesBody'));
  window.closeModal('propertiesModal');

  await window.loadLocal('/tmp/slowlocal');
  window.openSynchronize();
  check('leaving the granted folder offers the actions again',
    doc.getElementById('syncModal').className.indexOf('open') >= 0);
  window.closeModal('syncModal');

  // Both tab kinds offer transfers and moves now; the local tab below
  // proves the same granted folder is served there too.
  const savedStatusForLocalTab = responses['/api/status'];
  responses['/api/status'] = {
    tabs: [{ id: 1, name: 'local tab', connected: true, is_local: true,
      local_dir: SAF_DIR, remote_dir: '/tmp/slowlocal', error: '' }],
    active_tab: 1, paused: false, binary: '/usr/bin/sshboss-gui',
    local_dir: SAF_DIR, remote_dir: '/tmp/slowlocal'
  };
  await window.refreshStatus();
  await window.loadLocal(SAF_DIR);
  await window.loadRemote('/tmp/slowlocal');
  window.focusPane('local');
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  const localUploadsBefore = posted('/api/transfer/upload');
  await window.transfer('upload');
  check('a local tab offers transfers out of a granted folder',
    posted('/api/transfer/upload') === localUploadsBefore + 1,
    lastLogLine());
  const localConfirmsBefore = confirmMessages.length;
  const localMovesBefore = posted('/api/transfer/move');
  await window.moveToOtherPane();
  check('a local tab refuses unsafe moves out of a granted folder',
    confirmMessages.length === localConfirmsBefore &&
      posted('/api/transfer/move') === localMovesBefore && lastLogLine().includes('copy the item'),
    lastLogLine());
  responses['/api/status'] = savedStatusForLocalTab;
  await window.refreshStatus();
  await window.loadLocal('/tmp/slowlocal');
  if (safStubInstalled) window.SSHBossCore.safLimitationReason = undefined!;

  // ---- Local symbolic links ---------------------------------------------
  // The link dialog works on the local pane through /api/local/link and is
  // not offered for a granted folder, where links cannot exist.
  window.prompt = () => 'asked';
  window.focusPane('local');
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.promptLink('local');
  const linkCall = calls.filter(call => call.path === '/api/local/link').pop();
  check('the local pane offers symbolic links',
    linkCall && JSON.parse(linkCall.options.body).target === 'a.txt' &&
      JSON.parse(linkCall.options.body).name === 'asked' &&
      text('toast').includes('Created the symbolic link'),
    text('toast'));

  if (!window.SSHBossCore || typeof window.SSHBossCore.safLimitationReason !== 'function') {
    window.SSHBossCore = window.SSHBossCore || {};
    window.SSHBossCore.safLimitationReason = (action, path) =>
      (typeof path === 'string' && path.startsWith('content://') ? 'stub refuses ' + action : null);
    safStubInstalled = true;
  }
  await window.loadLocal(SAF_DIR);
  window.focusPane('local');
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  const linksBefore = posted('/api/local/link');
  await window.promptLink('local');
  check('a granted folder is not offered symbolic links',
    lastLogLine().includes(safReason('symlink')) &&
      posted('/api/local/link') === linksBefore,
    lastLogLine());
  await window.loadLocal('/tmp/slowlocal');
  if (safStubInstalled) window.SSHBossCore.safLimitationReason = undefined!;

  // ---- Missing SSH agent ------------------------------------------------
  // The site dialog names the reason agent login is not offered instead of
  // failing the connection later; the wording comes from the shared bundle.
  window.updateAgentHint('stub no agent');
  check('the site dialog explains a missing SSH agent',
    doc.getElementById('siteAgentHint').hidden === false &&
      text('siteAgentHint') === 'stub no agent',
    text('siteAgentHint'));
  window.updateAgentHint(null);
  check('the agent hint hides when the host has an agent',
    doc.getElementById('siteAgentHint').hidden === true,
    String(doc.getElementById('siteAgentHint').hidden));

  let agentStubInstalled = false;
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostDifferenceReason !== 'function') {
    window.SSHBossCore = window.SSHBossCore || {};
    window.SSHBossCore.hostDifferenceReason = () => 'stub no agent';
    agentStubInstalled = true;
  }
  const agentReason = window.sshAgentGap({ sshAgent: false });
  check('the agent gap asks the bundle for the reason',
    (agentStubInstalled ? agentReason === 'stub no agent' : agentReason.includes('private key')) &&
      window.sshAgentGap({ sshAgent: true }) === null,
    String(agentReason));
  if (agentStubInstalled) window.SSHBossCore.hostDifferenceReason = undefined!;

  // ---- Kerberos limits --------------------------------------------------
  // The Kerberos section explains its runtime requirement, and a missing
  // key-exchange capability is noted where a runtime is available.
  let gssapiStubInstalled = false;
  if (!window.SSHBossCore || typeof window.SSHBossCore.hostDifferenceReason !== 'function') {
    window.SSHBossCore = window.SSHBossCore || {};
    window.SSHBossCore.hostDifferenceReason = (capability) => 'stub no ' + capability;
    gssapiStubInstalled = true;
  }
  const kerberosReason = window.gssapiGap({ gssapi: false });
  check('the Kerberos gap names Linux and Windows runtime options',
    (gssapiStubInstalled ? kerberosReason === 'stub no gssapi' : kerberosReason.includes('Linux') && kerberosReason.includes('Windows')) &&
      window.gssapiGap({ gssapi: true }) === null,
    String(kerberosReason));
  const kexReason = window.gssapiKexGap({ gssapi: true });
  check('the key-exchange gap applies where the capability is off',
    (gssapiStubInstalled ? kexReason === 'stub no gssapiKex' : kexReason.includes('key exchange')) &&
      window.gssapiKexGap({ gssapi: false }) === null,
    String(kexReason));
  window.updateGssapiHint();
  const gssapiHintHidden = doc.getElementById('siteGssapiHint').hidden;
  // Which note this host shows depends on its capabilities: where Kerberos
  // is unavailable the note names supported runtimes; where only key
  // exchange is missing it is the key-exchange note; where both are wired
  // (the linux fixture) the hint stays hidden.
  const linuxCaps = gssapiStubInstalled ? null :
    window.SSHBossCore.hostCapabilities(window.__testHostCapabilities('linux'));
  const expectedHint = linuxCaps
    ? (window.gssapiGap(linuxCaps) || window.gssapiKexGap(linuxCaps) || '')
    : '';
  check('the Kerberos hint shows the gap reason',
    gssapiStubInstalled ? gssapiHintHidden === true :
      (gssapiHintHidden === !expectedHint && text('siteGssapiHint') === expectedHint),
    JSON.stringify({ stub: gssapiStubInstalled, hidden: gssapiHintHidden,
      hint: text('siteGssapiHint'), expected: expectedHint }));
  if (gssapiStubInstalled) window.SSHBossCore.hostDifferenceReason = undefined!;

  // ---- Shared multi-server monitor --------------------------------------
  // Exercise both the Android in-page shell and the independent desktop
  // window. The renderer itself is covered by TerminalRenderer.test.ts.
  await window.openServerMonitor();
  await new Promise(resolve => setTimeout(resolve, 80));
  check('monitor opens its shared component', doc.getElementById('serverMonitorModal').classList.contains('open') &&
    doc.querySelectorAll('#serverMonitorScreen .monitor-picker-item').length === 1);
  doc.querySelector('#serverMonitorScreen .monitor-picker-item input').click();
  [...doc.querySelectorAll('#serverMonitorScreen button')].find(b => b.textContent === 'Monitor selected servers')!.click();
  await new Promise(resolve => setTimeout(resolve, 80)); await new Promise(resolve => setTimeout(resolve, 80));
  check('monitor samples the selected session', calls.some(call => call.path === '/api/monitor/sample' &&
    JSON.parse(call.options.body).tabs.join() === '1'));
  check('monitor renders telemetry', text('serverMonitorScreen').includes('25.0%'));
  check('monitor loads persisted settings and network rates', calls.some(call => call.path === '/api/monitor/settings') &&
    text('serverMonitorScreen').includes('1.00 Mbps') && text('serverMonitorScreen').includes('2.00 Mbps'));
  const monitorCore = window.SSHBossCore;
  window.SSHBossCore = new Proxy(monitorCore, { get(target, key) {
    if (key === 'hostCapabilities') return () => target.hostCapabilities(window.__testHostCapabilities('android'));
    return Reflect.get(target, key);
  }});
  [...doc.querySelectorAll('#serverMonitorScreen button')].find(b => b.textContent === 'SSH shell')!.click();
  await new Promise(resolve => setTimeout(resolve, 80));
  check('monitor shell reuses the terminal endpoint', calls.some(call => call.path === '/api/session/terminal' &&
    JSON.parse(call.options.body).tab === 1) && doc.getElementById('terminalModal').classList.contains('open'));
  window.closeTerminal();
  await new Promise(resolve => setTimeout(resolve, 80));
  check('closing the monitor shell resumes monitoring', text('serverMonitorScreen').includes('Sampling selected servers') ||
    text('serverMonitorScreen').includes('servers selected'));
  window.SSHBossCore = monitorCore;
  {
    const internals = window.__TAURI_INTERNALS__;
    const originalInvoke = internals.invoke;
    internals.invoke = async (command: string, args: InvokeArgs) => command === 'sshboss_open_terminal_window'
      ? { label: 'terminal-monitor' } : originalInvoke(command, args);
    [...doc.querySelectorAll('#serverMonitorScreen button')].find(b => b.textContent === 'SSH shell')!.click();
    await new Promise(resolve => setTimeout(resolve, 80));
    check('opening a separate monitor shell resumes monitoring without closing the monitor',
      doc.getElementById('serverMonitorModal').classList.contains('open') &&
      [...doc.querySelectorAll('#serverMonitorScreen button')].some(b => b.textContent === 'Pause') &&
      !doc.getElementById('terminalModal').classList.contains('open'));
    const closedBefore = calls.filter(call => call.path === '/api/terminal/close').length;
    internals.invoke = async (command: string, args: InvokeArgs) => {
      if (command === 'sshboss_open_terminal_window') throw new Error('cannot create monitor window');
      return originalInvoke(command, args);
    };
    [...doc.querySelectorAll('#serverMonitorScreen button')].find(b => b.textContent === 'SSH shell')!.click();
    await new Promise(resolve => setTimeout(resolve, 80));
    check('a failed monitor shell resumes monitoring, closes its PTY and shows no in-app terminal',
      [...doc.querySelectorAll('#serverMonitorScreen button')].some(b => b.textContent === 'Pause') &&
      !doc.getElementById('terminalModal').classList.contains('open') &&
      calls.filter(call => call.path === '/api/terminal/close').length === closedBefore + 1 &&
      lastLogLine().includes('cannot create monitor window'));
    internals.invoke = originalInvoke;
  }
  window.closeServerMonitor();
  check('closing the monitor keeps the session tab', !doc.getElementById('serverMonitorModal').classList.contains('open') &&
    doc.getElementById('tabStrip').children.length === 1);

};

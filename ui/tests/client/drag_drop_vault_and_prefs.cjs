'use strict';

module.exports = async function runSuite(ctx) {
  const {
    fs, path, JSDOM, PAGE, html, themeCss, iconSvg,
    LOCAL_ENTRIES, REMOTE_ENTRIES, responses,
    customCommandsBody, preferencesBody, cleanupBody, propertiesBody,
    commanderLogicBody, vaultBackupBody,
    calls, nativeCallbacks, nativeListeners, errors, confirmMessages,
    mockState, dom, window, wait,
    check, text, errorLog, lastLogLine, countIn, value, options,
    doc,
  } = ctx;
  const { LOCAL_DIRS, REMOTE_DIRS } = mockState;
  // ---- Drag and drop between the panes --------------------------------
  function fakeTransfer() {
    const store = {};
    return {
      effectAllowed: '', dropEffect: '',
      setData(kind, value) { store[kind] = value; },
      getData(kind) { return store[kind] || ''; }
    };
  }
  const dragDt = fakeTransfer();
  const dragStart = { dataTransfer: dragDt };
  window.beginDrag('local', LOCAL_ENTRIES[0], dragStart);
  check('the drag payload carries the dragged names',
    JSON.parse(dragDt.getData('text/plain')).names.join(',') === 'a.txt',
    dragDt.getData('text/plain'));
  check('the payload names the source pane',
    JSON.parse(dragDt.getData('text/plain')).side === 'local',
    dragDt.getData('text/plain'));
  check('dragging an unselected entry selects it',
    window.selectedNames('local').join(',') === 'a.txt',
    window.selectedNames('local').join(','));

  const overEvent = {
    dataTransfer: dragDt,
    preventDefault() { this.prevented = true; }
  };
  window.dragOverPane('remote', overEvent);
  check('dragover on the other pane is accepted',
    overEvent.prevented === true, 'preventDefault not called');
  check('the drop target highlights',
    doc.getElementById('remotePane').className.indexOf('drop-target') >= 0,
    doc.getElementById('remotePane').className);

  const uploadsBefore = calls.filter(
    call => call.path === '/api/transfer/upload').length;
  await window.dropOnPane('remote', { dataTransfer: dragDt,
    preventDefault() {} });
  await wait(150);
  const uploadCalls = calls.filter(
    call => call.path === '/api/transfer/upload');
  check('dropping on the other pane queues an upload',
    uploadCalls.length === uploadsBefore + 1,
    uploadsBefore + ' -> ' + uploadCalls.length);
  const uploadBody = uploadCalls.length ?
    JSON.parse(uploadCalls[uploadCalls.length - 1].options.body) : {};
  check('the upload carries exactly the dragged names',
    (uploadBody.names || []).join(',') === 'a.txt',
    JSON.stringify(uploadBody.names));
  check('the upload is rooted in both panes',
    uploadBody.local_dir === '/tmp/slowlocal' &&
    uploadBody.remote_dir === '/tmp/slowremote',
    uploadBody.local_dir + ' / ' + uploadBody.remote_dir);
  check('the highlight cleared after the drop',
    doc.getElementById('remotePane').className.indexOf('drop-target') < 0,
    doc.getElementById('remotePane').className);

  // Files dragged from the operating system have no SSHBoss text payload; a
  // drop on the remote pane must post the actual File body to the upload API.
  const desktopFile = new window.File(['desktop upload'], 'desktop.txt',
    { type: 'text/plain' });
  const desktopDt = { files: [desktopFile], types: ['Files'], dropEffect: '' };
  const desktopOver = { dataTransfer: desktopDt,
    preventDefault() { this.prevented = true; } };
  window.dragOverPane('remote', desktopOver);
  check('dragover accepts a file from the desktop',
    desktopOver.prevented === true && desktopDt.dropEffect === 'copy');
  await window.dropOnPane('remote', { dataTransfer: desktopDt,
    preventDefault() {} });
  await wait(100);
  const desktopCalls = calls.filter(call =>
    call.path === '/api/transfer/drop');
  const desktopRequest = desktopCalls[desktopCalls.length - 1];
  const desktopBody = desktopRequest && desktopRequest.options.body
    ? JSON.parse(desktopRequest.options.body) : {};
  /* One request carries the bytes as base64 on every transport, so the same
   * handler serves the browser, the native window and the Android app. */
  check('desktop file bytes are queued for remote upload',
    !!desktopRequest &&
      Buffer.from(desktopBody.data_base64 || '', 'base64').toString() ===
        'desktop upload');
  check('desktop upload targets the remote pane directory',
    desktopBody.name === 'desktop.txt' &&
      desktopBody.remote_dir === '/tmp/slowremote' &&
      desktopBody.tab === 1,
    desktopRequest ? desktopRequest.options.body : 'no upload request');

  // A folder from the Linux file manager exposes FileSystemEntries. Some
  // browsers return directory children in batches, including an empty final
  // batch; nested and empty folders must both survive the drop.
  function fileEntry(name, contents) {
    const file = new window.File([contents], name);
    return { name, isFile: true, file(done) { done(file); } };
  }
  function directoryEntry(name, batches) {
    return { name, isDirectory: true, createReader() {
      let next = 0;
      return { readEntries(done) { done(batches[next++] || []); } };
    } };
  }
  const tree = directoryEntry('project', [
    [directoryEntry('empty', [[]]),
      directoryEntry('src', [
        [fileEntry('read %TIMESTAMP%.txt', 'preserve this literal name')], []])],
    []
  ]);
  const foldersBefore = calls.filter(c => c.path === '/api/transfer/drop-dir').length;
  const filesBefore = calls.filter(c => c.path === '/api/transfer/drop').length;
  await window.dropOnPane('remote', { dataTransfer: {
    items: [{ kind: 'file', webkitGetAsEntry() { return tree; } }],
    files: [], types: ['Files']
  }, preventDefault() {} });
  const folders = calls.filter(c => c.path === '/api/transfer/drop-dir')
    .slice(foldersBefore).map(c => JSON.parse(c.options.body).relative_path);
  check('desktop folders and empty subfolders are queued in order',
    folders.join(',') === 'project,project/empty,project/src', folders.join(','));
  const folderFiles = calls.filter(c => c.path === '/api/transfer/drop')
    .slice(filesBefore);
  const nestedBody = folderFiles.length ?
    JSON.parse(folderFiles[0].options.body) : {};
  check('nested desktop file keeps its relative path and bytes',
    folderFiles.length === 1 &&
      nestedBody.relative_path === 'project/src/read %TIMESTAMP%.txt' &&
      nestedBody.name === 'read %TIMESTAMP%.txt' &&
      Buffer.from(nestedBody.data_base64 || '', 'base64').toString() ===
        'preserve this literal name');

  // Enumeration failure is all-or-nothing, not a half-uploaded tree.
  const countBeforeInvalid = calls.filter(c =>
    c.path === '/api/transfer/drop' || c.path === '/api/transfer/drop-dir').length;
  await window.dropOnPane('remote', { dataTransfer: {
    items: [{ kind: 'file', webkitGetAsEntry() {
      return directoryEntry('unsafe', [[fileEntry('..', 'bad')], []]);
    } }], files: [], types: ['Files']
  }, preventDefault() {} });
  check('an unsafe folder entry queues nothing',
    calls.filter(c => c.path === '/api/transfer/drop' ||
      c.path === '/api/transfer/drop-dir').length === countBeforeInvalid);

  // The newer handle API is also usable if the browser has no Entry API.
  const handle = { kind: 'directory', name: 'via-handle',
    async *values() { yield { kind: 'file', name: 'x.txt',
      async getFile() { return new window.File(['handle'], 'x.txt'); } }; }
  };
  await window.dropOnPane('remote', { dataTransfer: {
    items: [{ kind: 'file', getAsFileSystemHandle() { return Promise.resolve(handle); } }],
    files: [], types: ['Files']
  }, preventDefault() {} });
  const handleFile = calls.filter(c => c.path === '/api/transfer/drop').pop();
  check('file system handles retain the directory of their file',
    !!handleFile && JSON.parse(handleFile.options.body).relative_path ===
      'via-handle/x.txt');

  // A drop on the pane the items came from queues nothing.
  const sameDt = fakeTransfer();
  window.beginDrag('local', LOCAL_ENTRIES[0], { dataTransfer: sameDt });
  const sameBefore = calls.filter(
    call => call.path === '/api/transfer/upload').length;
  await window.dropOnPane('local', { dataTransfer: sameDt,
    preventDefault() {} });
  await wait(60);
  check('a same-pane drop does not queue anything',
    calls.filter(call => call.path === '/api/transfer/upload').length ===
      sameBefore);

  // The packaged window swallows HTML5 drag-and-drop, so dragging a row to
  // the other panel is driven by pointer events everywhere. A press, a small
  // move and a release on the remote pane queues the same upload as F5.
  const pointerRow = doc.getElementById('localFileList').children[0];
  pointerRow.click();
  const pointerBefore = calls.filter(
    call => call.path === '/api/transfer/upload').length;
  pointerRow.dispatchEvent(new window.MouseEvent('pointerdown', {
    bubbles: true, button: 0, clientX: 10, clientY: 10 }));
  doc.dispatchEvent(new window.MouseEvent('pointermove', {
    bubbles: true, clientX: 10, clientY: 11 }));
  check('a sub-threshold move does not start a drag',
    !doc.querySelector('.pane-drag-ghost'));
  doc.dispatchEvent(new window.MouseEvent('pointermove', {
    bubbles: true, clientX: 80, clientY: 120 }));
  check('a pointer move past the threshold shows a drag ghost',
    !!doc.querySelector('.pane-drag-ghost'),
    'no ghost rendered');
  check('the dragged entry is selected for the transfer',
    window.selectedNames('local').join(',') === 'a.txt',
    window.selectedNames('local').join(','));
  doc.getElementById('remotePane').dispatchEvent(new window.MouseEvent('pointerup', {
    bubbles: true, clientX: 700, clientY: 300 }));
  await wait(150);
  const pointerCalls = calls.filter(
    call => call.path === '/api/transfer/upload');
  const pointerBody = pointerCalls.length ?
    JSON.parse(pointerCalls[pointerCalls.length - 1].options.body) : {};
  check('a pointer drag from local to remote queues an upload',
    pointerCalls.length === pointerBefore + 1,
    pointerBefore + ' -> ' + pointerCalls.length);
  check('the pointer drag carries the dragged name and both panes',
    (pointerBody.names || []).join(',') === 'a.txt' &&
      pointerBody.local_dir === '/tmp/slowlocal' &&
      pointerBody.remote_dir === '/tmp/slowremote',
    JSON.stringify(pointerBody));
  check('the drop clears the ghost and the highlight',
    !doc.querySelector('.pane-drag-ghost') &&
      !doc.body.classList.contains('pane-drag-active') &&
      doc.getElementById('remotePane').className.indexOf('drop-target') < 0);

  // Escape aborts the gesture without queueing a transfer or leaving a ghost.
  const escapeBefore = calls.filter(
    call => call.path === '/api/transfer/upload').length;
  pointerRow.dispatchEvent(new window.MouseEvent('pointerdown', {
    bubbles: true, button: 0, clientX: 10, clientY: 10 }));
  doc.dispatchEvent(new window.MouseEvent('pointermove', {
    bubbles: true, clientX: 60, clientY: 80 }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', {
    key: 'Escape', bubbles: true, cancelable: true }));
  doc.getElementById('remotePane').dispatchEvent(new window.MouseEvent('pointerup', {
    bubbles: true, clientX: 700, clientY: 300 }));
  await wait(80);
  check('Escape cancels the drag and queues nothing',
    calls.filter(call => call.path === '/api/transfer/upload').length === escapeBefore);
  check('the cancelled drag leaves no ghost behind',
    !doc.querySelector('.pane-drag-ghost') &&
      !doc.body.classList.contains('pane-drag-active'));

  // A finger on a row keeps the shell's gestures; only a mouse or pen drags.
  const touchDown = new window.MouseEvent('pointerdown', {
    bubbles: true, button: 0, clientX: 10, clientY: 10 });
  Object.defineProperty(touchDown, 'pointerType', { value: 'touch' });
  pointerRow.dispatchEvent(touchDown);
  doc.dispatchEvent(new window.MouseEvent('pointermove', {
    bubbles: true, clientX: 60, clientY: 80 }));
  check('a touch pointerdown does not start a file drag',
    !doc.querySelector('.pane-drag-ghost'));

  // Every API call goes through the native bridge: one backend, one route.
  check('every API call goes through the native bridge',
    calls.length > 0 && calls.every(call => call.options && call.options.method &&
      call.path.startsWith('/api/')),
    calls.filter(call => !(call.options && call.options.method)).map(c => c.path).join(','));

  // Failures and successes are recorded in the visible log.
  window.openSiteManager();
  await new Promise(resolve => setTimeout(resolve, 100));
  const originalOpen = responses['/api/tabs/open'];
  responses['/api/tabs/open'] = { success: false, error: 'Connection refused' };
  await window.connectFromSiteManager();
  check('a failed connection is visible in the log and permits another try',
    doc.getElementById('tabLogBtn').classList.contains('active') &&
    !doc.getElementById('siteConnectBtn').disabled &&
    lastLogLine().includes('Connection refused'));
  window.openSiteManager();
  responses['/api/tabs/open'] = { success: true, tab: {
    id: 1, session: { protocol: 'sftp' }
  } };
  await window.connectFromSiteManager();
  check('a successful connection clears progress and closes the site form',
    !doc.getElementById('siteModal').classList.contains('open') &&
    !doc.getElementById('siteConnectBtn').disabled && text('logOutput').includes('Connection established.'));
  responses['/api/tabs/open'] = originalOpen;

  // Automatic attempts must still ask for a host-key decision.
  responses['/api/auto-reconnect/tick'] = { success: true, attempted: 'restored', result: {
    success: false, challenge: { tab: 31, host: 'restored.example', port: 22, fingerprint: 'ssh-ed25519 SHA256:restore' }
  } };
  await window.pollAutoReconnect();
  check('automatic reconnect presents the host-key challenge without accepting it',
    doc.getElementById('hostKeyModal').classList.contains('open') &&
    text('hostKeyFingerprint') === 'ssh-ed25519 SHA256:restore');
  await window.cancelHostKey();
  responses['/api/auto-reconnect/tick'] = { success: true, attempted: 'restored', result: {
    success: false, error: 'Server rejected password authentication.'
  } };
  await window.pollAutoReconnect();
  check('automatic reconnect failures are visible in the log',
    lastLogLine().includes('Automatic reconnection failed for restored.') &&
    lastLogLine().includes('Server rejected password authentication.'));
  delete responses['/api/auto-reconnect/tick'];

  // Host keys are verified instead of accepted.
  window.openSiteManager();
  await new Promise(resolve => setTimeout(resolve, 100));
  let finishOpen;
  mockState.delayedTabOpen = new Promise(resolve => { finishOpen = resolve; });
  const beforeOpen = calls.filter(call => call.path === '/api/tabs/open').length;
  doc.getElementById('sitePass').value = 'secret-connection-test';
  const connecting = window.connectFromSiteManager();
  check('connection opens the log with details and disables duplicate attempts',
    !doc.getElementById('siteModal').classList.contains('open') &&
    doc.getElementById('tabLogBtn').classList.contains('active') &&
    doc.getElementById('siteConnectBtn').disabled &&
    text('logOutput').includes(doc.getElementById('siteHost').value) &&
    text('logOutput').includes('Waiting for the connection') &&
    !text('logOutput').includes('secret-connection-test'));
  const oldLogs = responses['/api/logs'];
  responses['/api/logs'] = { logs: [{ timestamp_ms: Date.now(), level: 'info',
    text: '[Connection 7] SSH handshake and host-key verification completed; starting authentication.' }] };
  await window.refreshLogs();
  check('backend connection stages appear in the log while the request is pending',
    text('logOutput').includes('SSH handshake and host-key verification completed'));
  responses['/api/logs'] = oldLogs;
  await window.connectFromSiteManager();
  check('repeated connection requests do not start another attempt',
    calls.filter(call => call.path === '/api/tabs/open').length === beforeOpen + 1);
  finishOpen({ status: 200, payload: responses['/api/tabs/open'] });
  await connecting;
  mockState.delayedTabOpen = null;
  await new Promise(resolve => setTimeout(resolve, 100));
  check('connection progress clears for a host-key challenge',
    !doc.getElementById('siteConnectBtn').disabled &&
    text('logOutput').includes('Host-key verification is required') &&
    !doc.getElementById('siteModal').classList.contains('open'));
  check('an unknown host key opens the verification dialog',
    doc.getElementById('hostKeyModal').className.indexOf('open') >= 0);
  check('the dialog shows the fingerprint',
    text('hostKeyFingerprint') ===
      'ssh-ed25519 255 SHA256:2cxQVcO3EC5SbPVedJPA1XHIV2sEvZzPVTIiBgoZaxM',
    text('hostKeyFingerprint'));
  check('the dialog names the host',
    text('hostKeyQuestion').indexOf('127.0.0.1 (port 2222)') >= 0, text('hostKeyQuestion'));
  await window.acceptHostKey();
  await new Promise(resolve => setTimeout(resolve, 150));
  const verify = calls.filter(call => call.path === '/api/tabs/verify').pop();
  check('connecting pins the fingerprint that was shown',
    verify && JSON.parse(verify.options.body).fingerprint ===
      'ssh-ed25519 255 SHA256:2cxQVcO3EC5SbPVedJPA1XHIV2sEvZzPVTIiBgoZaxM');
  check('remembering the key is the default',
    verify && JSON.parse(verify.options.body).remember === true);
  check('the pinned connection becomes the active tab',
    text('statusBadge').indexOf('Connected') >= 0, text('statusBadge'));
  const savedVerify = responses['/api/tabs/verify'];
  const failedKey = 'Failed to load PPK private key: PPK integrity check failed';
  responses['/api/tabs/verify'] = { success: false, error: failedKey };
  window.showHostKeyChallenge({ tab: 7, host: '127.0.0.1', port: 2222, role: 'destination', fingerprint: 'ssh-ed25519 SHA256:example' });
  await window.acceptHostKey();
  check('a private-key failure after verification does not blame the host key',
    lastLogLine().includes('Connection failed after host-key verification.') && lastLogLine().includes(failedKey) &&
      !lastLogLine().includes('Cannot connect with that host key.'));
  responses['/api/tabs/verify'] = { success: false, error: 'unknown destination key', challenge: {
    tab: 7, host: 'destination', port: 22, role: 'destination', fingerprint: 'ssh-ed25519 SHA256:destination' } };
  const beforeNextChallenge = doc.querySelectorAll('#logOutput .log-error').length;
  window.showHostKeyChallenge({ tab: 7, host: 'jump', port: 22, role: 'tunnel', fingerprint: 'ssh-ed25519 SHA256:jump' });
  await window.acceptHostKey();
  check('a second host-key challenge opens without logging a connection failure',
    doc.getElementById('hostKeyModal').classList.contains('open') &&
    text('hostKeyFingerprint') === 'ssh-ed25519 SHA256:destination' &&
    doc.querySelectorAll('#logOutput .log-error').length === beforeNextChallenge &&
    lastLogLine().includes('Host-key verification is required'));
  window.closeModal('hostKeyModal');
  responses['/api/tabs/verify'] = savedVerify;

  // A successful jump-host verification or reconnect for an RDP site must
  // return to the desktop flow, not request a file listing from an RDP tab.
  const oldStatus = responses['/api/status'];
  const oldReconnect = responses['/api/tabs/reconnect'];
  const rdpTab = {id: 77, name: 'RDP test', connected: true,
    session: {protocol: 'rdp', host: 'desktop.example', port: 3389, tunnel_enabled: true},
    local_dir: '/tmp/slowlocal', remote_dir: '/'};
  responses['/api/status'] = {...oldStatus, tabs: [rdpTab], active_tab: 77};
  responses['/api/tabs/verify'] = {success: true, tab: rdpTab};
  const beforeVerifyList = calls.filter(call => call.path.startsWith('/api/remote/list')).length;
  window.showHostKeyChallenge({tab: 77, host: 'jump', port: 22, role: 'tunnel', fingerprint: 'ssh-ed25519 SHA256:jump'});
  await window.acceptHostKey();
  check('verifying the RDP jump opens the remote desktop dialog without a file listing',
    doc.getElementById('remoteDesktopModal').classList.contains('open') &&
    doc.getElementById('remoteDesktopTunnel').checked && doc.getElementById('remoteDesktopTunnel').disabled &&
    calls.filter(call => call.path.startsWith('/api/remote/list')).length === beforeVerifyList);
  window.closeModal('remoteDesktopModal');
  responses['/api/tabs/reconnect'] = {success: true, tab: rdpTab};
  const beforeReconnectList = calls.filter(call => call.path.startsWith('/api/remote/list')).length;
  await window.reconnectTab();
  check('reconnecting an RDP tab returns to the desktop dialog without a file listing',
    doc.getElementById('remoteDesktopModal').classList.contains('open') &&
    calls.filter(call => call.path.startsWith('/api/remote/list')).length === beforeReconnectList);
  window.closeModal('remoteDesktopModal');
  responses['/api/auto-reconnect/tick'] = {success: true, attempted: 'RDP test', result: {success: true, tab: rdpTab}};
  const beforeAutoList = calls.filter(call => call.path.startsWith('/api/remote/list')).length;
  await window.pollAutoReconnect();
  check('automatic RDP reconnect returns to the desktop dialog without a file listing',
    doc.getElementById('remoteDesktopModal').classList.contains('open') &&
    calls.filter(call => call.path.startsWith('/api/remote/list')).length === beforeAutoList);
  window.closeModal('remoteDesktopModal');
  delete responses['/api/auto-reconnect/tick'];
  responses['/api/status'] = oldStatus;
  responses['/api/tabs/verify'] = savedVerify;
  responses['/api/tabs/reconnect'] = oldReconnect;
  await window.refreshStatus();

  window.showHelp();
  check('help opens the shortcut reference',
    doc.getElementById('helpModal').classList.contains('open'));
  const website = doc.querySelector('#helpModal a[href="https://fairuniversal.com"]');
  const previousOpenExternal = window.SSHBossCore.openExternalUri;
  let openedWebsite = '';
  window.SSHBossCore.openExternalUri = async url => { openedWebsite = url; return true; };
  if (website) website.click();
  await wait(0);
  check('help website opens in the external browser', !!website && openedWebsite === 'https://fairuniversal.com' &&
    doc.getElementById('helpModal').classList.contains('open'));
  window.SSHBossCore.openExternalUri = previousOpenExternal;
  window.closeModal('helpModal');

  // A byte drop saves directly to the local panel via /api/local/drop.
  const localDropBefore = calls.filter(c => c.path === '/api/local/drop').length;
  const localDropDirBefore = calls.filter(c => c.path === '/api/local/drop-dir').length;
  const localTree = directoryEntry('local-drop-dir', [
    [fileEntry('dropped-local.txt', 'hello local')],
    []
  ]);
  await window.dropOnPane('local', { dataTransfer: {
    items: [{ kind: 'file', webkitGetAsEntry() { return localTree; } }],
    files: [], types: ['Files']
  }, preventDefault() {} });
  const localDropBody = JSON.parse(
    calls.filter(c => c.path === '/api/local/drop').pop().options.body);
  check('dropping a folder on the local pane calls /api/local/drop-dir and /api/local/drop',
    calls.filter(c => c.path === '/api/local/drop-dir').length === localDropDirBefore + 1 &&
      calls.filter(c => c.path === '/api/local/drop').length === localDropBefore + 1 &&
      localDropBody.local_dir === '/tmp/slowlocal' &&
      localDropBody.relative_path === 'local-drop-dir/dropped-local.txt' &&
      Buffer.from(localDropBody.data_base64, 'base64').toString() === 'hello local',
    JSON.stringify({ ...localDropBody, data_base64: '...' }));

  // Site manager renders folder hierarchy and supports deleting a folder.
  check('site manager renders folder header for slash-delimited site',
    doc.querySelectorAll('#siteList .site-folder').length === 1);
  await window.deleteSiteFolder('GUI');
  const folderDel = calls.filter(c => c.path === '/api/sessions/delete').pop();
  check('deleting a site folder posts folder:true',
    folderDel && JSON.parse(folderDel.options.body).name === 'GUI' &&
      JSON.parse(folderDel.options.body).folder === true);

  window.fillSiteForm({name: 'jump-site', host: 'destination.example', protocol: 'sftp',
    tunnel: true, tunnel_host: 'jump.example', tunnel_port: 2222,
    tunnel_username: 'jumper', tunnel_password: 'jump-secret',
    tunnel_passphrase: 'phrase', tunnel_hostkey: 'SHA256:jump',
    tunnel_local_port: 22222, auth_gssapi: false, auth_gssapi_kex: true,
    gssapi_fwd_tgt: true, logical_host: 'srv.example.org'});
  check('site manager restores SSH tunnel settings',
    doc.getElementById('siteTunnel').checked &&
    doc.getElementById('siteTunnelHost').value === 'jump.example' &&
    doc.getElementById('siteTunnelPort').value === '2222' &&
    doc.getElementById('siteTunnelHostKey').value === 'SHA256:jump' &&
    !doc.getElementById('siteTunnelFields').disabled);
  check('site manager restores tunnel local port and Kerberos settings',
    doc.getElementById('siteTunnelLocalPort').value === '22222' &&
    !doc.getElementById('siteGssapiAuth').checked &&
    doc.getElementById('siteGssapiKex').checked &&
    doc.getElementById('siteGssapiFwdTgt').checked &&
    doc.getElementById('siteLogicalHost').value === 'srv.example.org');
  doc.getElementById('siteTunnelRemember').checked = false;
  await window.saveSite();
  const tunnelSave = JSON.parse(calls.filter(c => c.path === '/api/sessions/save').pop().options.body);
  check('tunnel credentials are saved only when requested',
    tunnelSave.session.tunnel && tunnelSave.session.tunnel_host === 'jump.example' &&
    tunnelSave.session.tunnel_password === '' && tunnelSave.session.tunnel_passphrase === '');
  check('Kerberos settings and tunnel local port are saved with the site',
    tunnelSave.session.tunnel_local_port === 22222 &&
    tunnelSave.session.auth_gssapi === false &&
    tunnelSave.session.auth_gssapi_kex === true &&
    tunnelSave.session.gssapi_fwd_tgt === true &&
    tunnelSave.session.logical_host === 'srv.example.org',
    JSON.stringify(tunnelSave.session));
  window.showHostKeyChallenge({tab: 1, role: 'tunnel', host: 'jump.example', port: 2222,
    fingerprint: 'SHA256:jump'});
  check('host-key dialog distinguishes the SSH tunnel host',
    text('hostKeyQuestion').includes('SSH tunnel host') && text('hostKeyQuestion').includes('jump.example'));
  await window.acceptHostKey();
  const tunnelVerify = JSON.parse(calls.filter(c => c.path === '/api/tabs/verify').pop().options.body);
  check('host-key confirmation carries the tunnel role', tunnelVerify.role === 'tunnel');
  window.showHostKeyChallenge({tab: 1, role: 'tunnel', host: 'jump.example', port: 2222,
    fingerprint: 'SHA256:changed', changed: true});
  check('changed tunnel keys carry a prominent warning and do not default to remember',
    text('hostKeyTitle') === 'Changed host key' &&
    text('hostKeyQuestion').includes('connection may be intercepted') &&
    !text('hostKeyQuestion').includes('not cached yet') &&
    !doc.getElementById('hostKeyRemember').checked);
  await window.cancelHostKey();
  window.newSite();
  check('a new site resets and disables SSH tunnel fields',
    !doc.getElementById('siteTunnel').checked && doc.getElementById('siteTunnelFields').disabled &&
    doc.getElementById('siteTunnelPass').value === '');
  check('a new site defaults Kerberos on without delegation or key exchange',
    doc.getElementById('siteGssapiAuth').checked &&
    !doc.getElementById('siteGssapiKex').checked &&
    !doc.getElementById('siteGssapiFwdTgt').checked &&
    doc.getElementById('siteTunnelLocalPort').value === '0');

  // The site form's port follows the protocol while it is still a default,
  // and keeps a port the user typed. The form used to leave 22 under every
  // protocol, so an FTP site was stored with the SSH port.
  window.newSite();
  doc.getElementById('siteProtocol').value = 'ftp';
  window.siteProtocolChanged();
  check('choosing FTP in the site form moves both Port and Alt Port to 21',
    doc.getElementById('sitePort').value === '21' &&
    doc.getElementById('siteAltPort').value === '21');
  doc.getElementById('siteProtocol').value = 'webdav';
  window.siteProtocolChanged();
  check('the site form offers WebDAV over HTTPS on port 443',
    doc.getElementById('sitePort').value === '443');
  doc.getElementById('sitePort').value = '8443';
  doc.getElementById('siteProtocol').value = 's3';
  window.siteProtocolChanged();
  check('a port the user typed survives a protocol change',
    doc.getElementById('sitePort').value === '8443');
  doc.getElementById('sitePort').value = '';
  doc.getElementById('siteProtocol').value = 'sftp';
  window.siteProtocolChanged();
  check('an empty port takes the default of the new protocol',
    doc.getElementById('sitePort').value === '22');
  window.fillSiteForm({ name: 'legacy', protocol: 'ftps', host: 'h', port: 0 });
  check('a stored site without a port shows the port of its protocol',
    doc.getElementById('sitePort').value === '990' &&
      window.currentSiteForm().port === 990);
  // Upstream keeps explicit TLS ('ftpes://') and implicit TLS ('ftps://')
  // apart, so a site says which one it uses instead of a bare 'FTP'.
  const protocolOptions = Array.from(doc.getElementById('siteProtocol').options)
    .map(option => option.value);
  check('the site form offers both TLS schemes',
    protocolOptions.includes('ftpes') && protocolOptions.includes('ftps'));
  window.fillSiteForm({ name: 'explicit', protocol: 'ftpes', host: 'h', port: 0 });
  window.siteProtocolChanged();
  check('a stored explicit-TLS site opens on FTP port 21',
    doc.getElementById('sitePort').value === '21' &&
      window.currentSiteForm().protocol === 'ftpes');

  // A mirror deletes at the target, so the dialogue says so and is one-way.
  window.openSynchronize();
  check('the sync dialog is not still mirroring from a previous visit',
    doc.getElementById('syncMirror').checked === false);
  doc.getElementById('syncMode').value = 'both';
  doc.getElementById('syncMirror').checked = true;
  window.syncMirrorChanged();
  check('a mirror is one-way', doc.getElementById('syncMode').value === 'remote',
    doc.getElementById('syncMode').value);
  check('a mirror deletes obsolete files', doc.getElementById('syncDelete').checked === true);
  check('a mirror says that it deletes',
    doc.getElementById('syncHint').textContent.indexOf('deletes') >= 0,
    doc.getElementById('syncHint').textContent);
  await window.previewSynchronization();
  const mirrorPreview = calls.filter(c => c.path === '/api/sync/preview').pop();
  check('the mirror choice reaches the backend',
    mirrorPreview && JSON.parse(mirrorPreview.options.body).mirror === true);
  window.closeModal('syncModal');

  // Synchronize conflict policy selector and resolution bar.
  window.openSynchronize();
  await window.resolveSyncConflictPolicy('newer');
  const syncPrev = calls.filter(c => c.path === '/api/sync/preview').pop();
  check('conflict resolution updates sync preview payload',
    syncPrev && JSON.parse(syncPrev.options.body).conflict === 'newer');
  window.closeModal('syncModal');

  // Queue priority control and ARIA / keyboard navigation.
  await window.prioritizeTask(1, 'top');
  const prioCall = calls.filter(c => c.path === '/api/queue/priority').pop();
  check('prioritizeTask posts to /api/queue/priority',
    prioCall && JSON.parse(prioCall.options.body).task_id === 1 &&
      JSON.parse(prioCall.options.body).position === 'top');
  check('panes and tables expose ARIA roles',
    doc.getElementById('localPane').getAttribute('role') === 'region' &&
      doc.getElementById('remotePane').getAttribute('role') === 'region');
  doc.getElementById('localPane').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
  doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
  check('ArrowDown advances selection in the focused pane',
    doc.getElementById('localFileList').children[1].getAttribute('aria-selected') === 'true');

  // Explorer-style single-panel view: the focused pane fills the window,
  // the other is hidden, and the choice survives a reload.
  window.toggleExplorerMode();
  const main = doc.querySelector('.commander-main');
  check('explorer mode marks the layout and hides the unfocused pane',
    main.classList.contains('explorer-mode') &&
      doc.getElementById('remotePane').style.display === 'none' &&
      doc.getElementById('localPane').style.display !== 'none',
    'remote=' + doc.getElementById('remotePane').style.display);
  check('explorer choice is persisted',
    window.localStorage.getItem('sshboss-explorer') === '1');
  window.toggleExplorerMode();
  check('leaving explorer mode shows both panes again',
    !main.classList.contains('explorer-mode') &&
      doc.getElementById('remotePane').style.display !== 'none');

  // A local-to-local tab form has two directories and hides every server
  // field; the workspace dialog lists, saves, opens and deletes named groups.
  window.fillSiteForm({ name: 'local pair', protocol: 'local',
    local_dir: '/tmp/slowlocal', other_local_dir: '/tmp/slowremote' });
  window.siteProtocolChanged();
  const localForm = window.currentSiteForm();
  check('the site form offers a two-local-directory mode',
    localForm.protocol === 'local' && localForm.local_dir === '/tmp/slowlocal' &&
      localForm.other_local_dir === '/tmp/slowremote');
  check('local mode hides the server fields and offers Open',
    doc.getElementById('siteHost').closest('.form-row').style.display === 'none' &&
      doc.getElementById('siteOtherLocalDir').closest('.form-row').style.display !== 'none' &&
      text('siteConnectBtn') === 'Open');

  await window.openWorkspaces();
  check('workspace dialog lists stored workspaces',
    doc.getElementById('workspacesModal').className.indexOf('open') >= 0 &&
      doc.getElementById('workspaceList').children.length === 1 &&
      text('workspaceList').indexOf('stored') >= 0, text('workspaceList'));
  doc.getElementById('workspaceName').value = 'demo';
  await window.saveWorkspaceFromModal();
  const wsSave = calls.filter(call => call.path === '/api/workspaces/save').pop();
  check('saving a workspace posts its name',
    wsSave && JSON.parse(wsSave.options.body).name === 'demo');
  mockState.confirmResult = true;
  await window.openWorkspace('stored');
  const wsOpen = calls.filter(call => call.path === '/api/workspaces/open').pop();
  check('opening a workspace posts its name and adopts its active tab',
    wsOpen && JSON.parse(wsOpen.options.body).name === 'stored' &&
      calls.some(call => call.path === '/api/status'));
  await window.deleteWorkspace('stored');
  const wsDelete = calls.filter(call => call.path === '/api/workspaces/delete').pop();
  check('deleting a workspace posts its name',
    wsDelete && JSON.parse(wsDelete.options.body).name === 'stored');
  window.closeModal('workspacesModal');

  // Custom commands are persisted, preview their remote target, and run
  // only on the selected entry after confirmation.
  await window.openCustomCommands();
  check('custom commands dialog lists the persisted templates',
    doc.getElementById('customCommandsList').children.length === 2);
  doc.getElementById('customCmdName').value = 'List it';
  doc.getElementById('customCmdCommand').value = 'ls {file}';
  doc.getElementById('customCmdScope').value = 'remote';
  await window.saveCustomCommand();
  const cmdSave = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'save').pop();
  const savePayload = cmdSave ? JSON.parse(cmdSave.options.body) : {};
  check('saving a template posts its name, command and scope',
    savePayload.action === 'save' && savePayload.name === 'List it' &&
      savePayload.command === 'ls {file}' && savePayload.scope === 'remote');
  check('saved template joins the dialog list',
    doc.getElementById('customCommandsList').children.length === 3);

  window.selectCustomCommand(0);
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  const priorRuns = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'run').length;
  mockState.confirmResult = false;
  await window.runCustomCommand();
  const preview = confirmMessages[confirmMessages.length - 1] || '';
  const declinedRuns = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'run').length;
  check('custom command confirmation previews the command and selected name',
    preview.includes('checksum sha-256 keep.txt') && preview.includes('keep.txt') &&
      preview.toLowerCase().includes('remote panel'), preview);
  check('declining a custom command confirmation queues no work',
    declinedRuns === priorRuns);

  /* A template saved for one side must not run on the other side's names:
   * remote `checksum sha-256 keep.txt` against the local pane would check a
   * different file. The page refuses it by name instead of posting it. */
  const beforeMismatch = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'run').length;
  window.selectCustomCommand(0);
  doc.getElementById('localPane')
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  doc.getElementById('localFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.runCustomCommand();
  const refusals = lastLogLine();
  const afterMismatch = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'run').length;
  check('a template saved for one side is refused on the other side by name',
    afterMismatch === beforeMismatch && refusals.includes('Checksum') &&
      refusals.toLowerCase().includes('remote'), refusals);
  window.selectCustomCommand(0);
  window.focusPane('remote');
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));

  mockState.confirmResult = true;
  await window.runCustomCommand();
  const customRun = calls.filter(call => call.path === '/api/custom-commands' &&
    JSON.parse(call.options.body || '{}').action === 'run').pop();
  const customPayload = customRun ? JSON.parse(customRun.options.body) : {};
  check('confirmed custom command runs only on the selected remote entry',
    customPayload.action === 'run' && customPayload.tab === 1 &&
      customPayload.pane === 'remote' &&
      Array.isArray(customPayload.filenames) &&
      customPayload.filenames.length === 1 &&
      customPayload.filenames[0] === 'keep.txt', JSON.stringify(customPayload));
  check('custom command results are rendered as text',
    text('customCommandsResult').includes('keep.txt') &&
      text('customCommandsResult').includes('SHA-256 verified'),
    text('customCommandsResult'));
  window.closeModal('customCommandsModal');

  responses['/api/shell/pending'] = { success: false, error: 'share manifest disk full' };
  await window.checkShellPending();
  check('pending share publication errors reach the user log', lastLogLine().includes('share manifest disk full'), lastLogLine());
  responses['/api/shell/pending'] = { success: true, pending: [] };
  await window.checkShellPending();

  /* A file-manager selection is offered in a dialog; only confirming
   * it queues anything, and names are shown as text, never markup. */
  responses['/api/shell/pending'] = { success: true, pending: [{
    id: 'a'.repeat(32), created: 1,
    items: [ { name: 'a.txt', path: '/home/u/a.txt', is_dir: false, size: 3 },
             { name: 'folder', path: '/home/u/folder', is_dir: true, size: 0 },
             { name: '<img>.png', path: '/home/u/x.png', is_dir: false, size: 1 } ] }] };
  await window.checkShellPending();
  check('shell offer dialog opened',
    doc.getElementById('shellUploadModal').classList.contains('open'));
  check('shell offer lists the files',
    doc.getElementById('shellUploadList').children.length === 3);
  check('shell offer treats names as text',
    doc.getElementById('shellUploadList').innerHTML.includes('&lt;img&gt;.png'));
  check('shell offer names the target directory',
    text('shellUploadButton').startsWith('Upload to /'), text('shellUploadButton'));
  check('offering queues nothing',
    !calls.some(call => call.path === '/api/shell/consume'));
  responses['/api/shell/pending'] = { success: true, pending: [] };
  await window.shellUploadConfirm();
  const shellConsume = calls.filter(call => call.path === '/api/shell/consume').pop();
  const shellPayload = shellConsume ? JSON.parse(shellConsume.options.body) : {};
  check('confirming posts the selection id against the active tab',
    shellPayload.id === 'a'.repeat(32) && shellPayload.tab === 1,
    JSON.stringify(shellPayload));
  check('confirmed shell upload closes the dialog',
    !doc.getElementById('shellUploadModal').classList.contains('open'));

  // A file that is still there but cannot be queued is reported with the
  // reason, not described as missing.
  responses['/api/shell/pending'] = { success: true, pending: [{
    id: 'b'.repeat(32), created: 1,
    items: [ { name: 'locked.txt', path: '/home/u/locked.txt', is_dir: false, size: 3 }] }] };
  await window.checkShellPending();
  responses['/api/shell/consume'] = { success: true, queued: [], missing: [],
    refused: [{ name: 'locked.txt', error: 'The destination already exists.' }] };
  await window.shellUploadConfirm();
  check('a refused file is reported with its reason',
    lastLogLine().includes('locked.txt: The destination already exists.'),
    lastLogLine());
  responses['/api/shell/consume'] = { success: true, queued: ['a.txt', 'folder'],
    missing: [], refused: [], remote_dir: '/tmp/slowremote' };
  responses['/api/shell/pending'] = { success: true, pending: [] };

  /* Directory bookmarks: one list per panel, stored by the backend; the
   * dialog jumps to a saved directory and never treats a name as markup. */
  await window.openBookmarks('remote');
  check('bookmark dialog lists the selected panel bookmarks',
    doc.getElementById('bookmarksModal').classList.contains('open') &&
      doc.getElementById('bookmarkList').children.length === 1 &&
      text('bookmarkList').includes('logs') &&
      text('bookmarkStatus').includes('1 bookmark in the Remote panel'),
    text('bookmarkList') + ' / ' + text('bookmarkStatus'));
  const localListBefore = calls.filter(call => call.path === '/api/local/list').length;
  await window.goBookmark('local', '/tmp/slowlocal');
  check('a local bookmark loads its directory in the local panel',
    calls.filter(call => call.path === '/api/local/list').length ===
      localListBefore + 1 &&
      !doc.getElementById('bookmarksModal').classList.contains('open'));
  window.prompt = () => 'work';
  await window.addBookmark('local');
  const bookmarkSave = calls.filter(call => call.path === '/api/bookmarks/save').pop();
  const bookmarkPayload = bookmarkSave ? JSON.parse(bookmarkSave.options.body) : {};
  check('adding a bookmark posts the panel, name and directory',
    bookmarkPayload.side === 'local' && bookmarkPayload.name === 'work' &&
      bookmarkPayload.path === '/tmp/slowlocal',
    JSON.stringify(bookmarkPayload));
  await window.deleteBookmark('local', 'home');
  const bookmarkDelete = calls.filter(call => call.path === '/api/bookmarks/delete').pop();
  check('deleting a bookmark posts its panel and name',
    bookmarkDelete && JSON.parse(bookmarkDelete.options.body).side === 'local' &&
      JSON.parse(bookmarkDelete.options.body).name === 'home');
  check('bookmark names are inserted as text, not markup',
    doc.getElementById('bookmarkList').innerHTML.includes('home') &&
      !doc.getElementById('bookmarkList').innerHTML.includes('<script'));
  check('a bookmark list is rendered from the panel the request named',
    !doc.getElementById('bookmarkList').innerHTML.includes('logs'));
  window.closeModal('bookmarksModal');

  /* Generate URL: password omitted by default, included only on request. */
  await window.openSessionUrl();
  check('the session URL dialog shows a URL without the password',
    doc.getElementById('sessionUrlModal').classList.contains('open') &&
      value('sessionUrlText') === 'sftp://user@127.0.0.1:2222/tmp/slowremote/' &&
      !doc.getElementById('urlIncludePassword').checked,
    value('sessionUrlText'));
  check('the dialog offers the stored password explicitly',
    text('sessionUrlStatus').includes('Tick the box'));
  doc.getElementById('urlIncludePassword').checked = true;
  await window.loadSessionUrl();
  const urlCall = calls.filter(call => call.path === '/api/session/url').pop();
  check('asking for the password asks the backend for it',
    urlCall && urlCall.url.includes('password=1') &&
      value('sessionUrlText').includes('secret%20word') &&
      text('sessionUrlStatus').includes('Treat it as a secret'),
    urlCall && urlCall.url);
  window.closeModal('sessionUrlModal');

  /* Import sessions: the scan lists names without passwords; only ticked
   * sites are posted, and the site list is reloaded afterwards. */
  await window.openImportSessions();
  check('import dialog scans the chosen source',
    doc.getElementById('importSessionsModal').classList.contains('open') &&
      doc.getElementById('importList').children.length === 2 &&
      text('importList').includes('prod') && text('importList').includes('staging'),
    text('importList'));
  check('a skipped import entry says why',
    text('importStatus').includes('Only a Host line with one plain alias'),
    text('importStatus'));
  check('the import scan never lists a password',
    !text('importList').includes('secret') &&
      !text('importStatus').includes('secret'));
  const importPostsBefore = calls.filter(call => call.path === '/api/sessions/import' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').length;
  doc.getElementById('importPath').value = '/changed/source';
  await window.runSessionImport();
  check('changing the import path requires a fresh scan before importing',
    calls.filter(call => call.path === '/api/sessions/import' &&
      (call.options.method || 'GET').toUpperCase() === 'POST').length === importPostsBefore);
  doc.getElementById('importPath').value = '';
  doc.querySelectorAll('#importList input[type="checkbox"]')[1].checked = false;
  const sessionsBefore = calls.filter(call => call.path === '/api/sessions').length;
  doc.getElementById('importOverwrite').checked = true;
  await window.runSessionImport();
  const importCall = calls.filter(call => call.path === '/api/sessions/import' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').pop();
  const importPayload = importCall ? JSON.parse(importCall.options.body) : {};
  check('importing posts only the ticked sites and the overwrite choice',
    importPayload.source === 'openssh' &&
      JSON.stringify(importPayload.names) === JSON.stringify(['prod']) &&
      importPayload.overwrite === true && importPayload.fingerprint === 'fixture-digest', JSON.stringify(importPayload));
  check('a finished import reloads the stored site list',
    calls.filter(call => call.path === '/api/sessions').length > sessionsBefore);
  window.closeModal('importSessionsModal');

  const previousVaultStatus = responses['/api/vault/status'];
  responses['/api/vault/status'] = { success: false, error: 'Configuration is locked by another instance.' };
  const gated = await window.requireLocalVaultUnlock();
  check('configuration startup errors remain visible and block vault setup',
    gated === false && doc.getElementById('vaultGate').style.display === 'flex' &&
      doc.getElementById('vaultUnlockButton').disabled && text('vaultGateError').includes('another instance') &&
      doc.getElementById('vaultPasswordFields').style.display === 'none' &&
      doc.getElementById('vaultRetryButton').style.display === '');
  responses['/api/vault/retry-lock'] = { success: false, error: 'Still locked.' };
  const retryFailed = await window.retryVaultConfigurationLock();
  check('retrying configuration lock while still held surfaces the error and keeps Retry active',
    retryFailed === false && text('vaultGateError').includes('Still locked.') &&
      !doc.getElementById('vaultRetryButton').disabled);
  responses['/api/vault/retry-lock'] = { success: true };
  responses['/api/vault/status'] = previousVaultStatus;
  const retrySucceeded = await window.retryVaultConfigurationLock();
  check('retrying configuration lock after release recovers and closes vaultGate',
    retrySucceeded === true &&
      calls.some(call => call.path === '/api/vault/retry-lock') &&
      doc.getElementById('vaultGate').style.display === 'none' &&
      doc.getElementById('vaultPasswordFields').style.display === '');
  delete responses['/api/vault/retry-lock'];
  doc.getElementById('vaultUnlockButton').disabled = false;
  doc.getElementById('vaultGateError').textContent = '';

  {
    const originalUserAgent = Object.getOwnPropertyDescriptor(window.navigator, 'userAgent');
    Object.defineProperty(window.navigator, 'userAgent', {configurable: true, value: 'Android'});
    const originalInvoke = window.__TAURI_INTERNALS__.invoke;
    const bioCalls = [];
    let bioStatus = {available: true, enabled: true};
    let unlockSucceeds = false;
    window.__TAURI_INTERNALS__.invoke = async (cmd, args) => {
      if (!cmd.startsWith('sshboss_biometric_')) return originalInvoke(cmd, args);
      bioCalls.push({cmd, args});
      if (cmd === 'sshboss_biometric_status') return bioStatus;
      if (cmd === 'sshboss_biometric_unlock' && !unlockSucceeds) throw new Error('cancelled');
      return {success: true};
    };
    responses['/api/vault/status'] = {success: true, vault: 'locked'};
    let gatePromise = window.requireLocalVaultUnlock();
    await wait(20);
    check('Android vault offers biometric unlock only when enrolled', doc.getElementById('vaultBiometricButton').style.display !== 'none' && doc.getElementById('vaultBiometricEnrollRow').style.display === 'none');
    await doc.getElementById('vaultBiometricButton').onclick();
    check('cancelled biometric authentication keeps the password gate open', doc.getElementById('vaultGate').style.display === 'flex' && text('vaultGateError').includes('password'));
    unlockSucceeds = true;
    await doc.getElementById('vaultBiometricButton').onclick();
    check('successful biometric unlock closes gate without passing a password to the page', await gatePromise && bioCalls.filter(c => c.cmd === 'sshboss_biometric_unlock').every(c => !c.args));
    bioStatus = {available: true, enabled: true};
    gatePromise = window.requireLocalVaultUnlock();
    await wait(20);
    await doc.getElementById('vaultBiometricDisable').onclick();
    check('biometric unlock can be disabled from the password gate', bioCalls.some(c => c.cmd === 'sshboss_biometric_disable') && doc.getElementById('vaultBiometricButton').style.display === 'none');
    doc.getElementById('vaultPassword').value = 'vault-password';
    await doc.getElementById('vaultGateForm').onsubmit({preventDefault() {}});
    await gatePromise;
    bioStatus = {available: true, enabled: false};
    gatePromise = window.requireLocalVaultUnlock();
    await wait(20);
    check('biometric enrollment is opt-in', doc.getElementById('vaultBiometricEnrollRow').style.display !== 'none' && !doc.getElementById('vaultBiometricEnroll').checked);
    doc.getElementById('vaultBiometricEnroll').checked = true;
    doc.getElementById('vaultPassword').value = 'vault-password';
    await doc.getElementById('vaultGateForm').onsubmit({preventDefault() {}});
    check('password unlock explicitly enrolls biometrics only after success', await gatePromise && bioCalls.some(c => c.cmd === 'sshboss_biometric_enroll' && c.args.password === 'vault-password') && !doc.getElementById('vaultPassword').value);
    responses['/api/vault/status'] = previousVaultStatus;
    window.__TAURI_INTERNALS__.invoke = originalInvoke;
    if (originalUserAgent) Object.defineProperty(window.navigator, 'userAgent', originalUserAgent);
    else delete window.navigator.userAgent;
  }

  window.openVaultPasswordChange();
  doc.getElementById('vaultCurrentPassword').value = 'old vault password';
  doc.getElementById('vaultNewPassword').value = 'new vault password';
  doc.getElementById('vaultNewPasswordConfirm').value = 'different';
  await window.changeVaultPassword();
  check('vault password change rejects mismatched confirmation', !calls.some(call => call.path === '/api/vault/change-password'));
  doc.getElementById('vaultNewPasswordConfirm').value = 'new vault password';
  responses['/api/vault/change-password'] = {success: true};
  await window.changeVaultPassword();
  const rekey = calls.filter(call => call.path === '/api/vault/change-password').pop();
  const rekeyBody = JSON.parse(rekey.options.body);
  check('vault password change sends both passwords and clears inputs',
    rekeyBody.current_password === 'old vault password' && rekeyBody.new_password === 'new vault password' &&
    !value('vaultCurrentPassword') && !value('vaultNewPassword') && !value('vaultNewPasswordConfirm') &&
    text('vaultChangeStatus').includes('Vault password changed.'));
  doc.getElementById('vaultCurrentPassword').value = 'secret';
  window.closeVaultPasswordChange();
  check('closing the password dialog clears secrets', !value('vaultCurrentPassword'));
  delete responses['/api/vault/change-password'];

  window.openFullBackup();
  check('full backup dialog opens', doc.getElementById('fullBackupModal').classList.contains('open'));
  doc.getElementById('fullBackupPassword').value = 'long-backup-password';
  doc.getElementById('fullBackupConfirm').value = 'mismatch';
  await window.exportFullBackup();
  check('full backup rejects mismatched passwords', !calls.some(call => call.path === '/api/backup/export'));
  doc.getElementById('fullBackupConfirm').value = 'long-backup-password';
  await window.exportFullBackup();
  const fullExport = calls.filter(call => call.path === '/api/backup/export').pop();
  check('full backup exports with an independent password and clears it',
    fullExport && JSON.parse(fullExport.options.body).password === 'long-backup-password' && value('fullBackupPassword') === '');
  check('full backup restore requires choosing a backup file first',
    !doc.getElementById('fullBackupImport').disabled);
  await window.importFullBackup();
  check('full backup restore without file sends nothing',
    !calls.some(call => call.path === '/api/backup/import') &&
      text('fullBackupStatus').includes('Choose a full backup file first.'));
  const fullBackupFile = new window.File([new Uint8Array([83, 83, 72, 66, 66, 65, 75, 49, 1])], 'backup.sshbossbak');
  Object.defineProperty(doc.getElementById('fullBackupFile'), 'files',
    { value: [fullBackupFile], configurable: true });
  doc.getElementById('fullBackupPassword').value = 'long-backup-password';
  await window.importFullBackup();
  check('full backup restore requires explicit replace confirmation',
    !calls.some(call => call.path === '/api/backup/import') &&
      text('fullBackupStatus').includes('Confirm replacing current configuration'));
  doc.getElementById('fullBackupPassword').value = 'long-backup-password';
  doc.getElementById('fullBackupConfirmReplace').checked = true;
  await window.importFullBackup();
  const fullImport = calls.filter(call => call.path === '/api/backup/import').pop();
  const fullImportBody = fullImport ? JSON.parse(fullImport.options.body) : {};
  check('full backup restore posts base64 backup with confirmation and clears secrets',
    fullImportBody.password === 'long-backup-password' &&
      fullImportBody.confirm_replace === true &&
      fullImportBody.data_base64 === 'U1NIQkJBSzEB' &&
      value('fullBackupPassword') === '' &&
      !doc.getElementById('fullBackupConfirmReplace').checked &&
      text('fullBackupStatus').includes('Full backup restored.'));
  window.closeFullBackup();

  /* New backup passwords use the same eight-character floor as the vault. */
  window.openFullBackup();
  const exportsBeforeFloor = calls.filter(call => call.path === '/api/backup/export').length;
  doc.getElementById('fullBackupPassword').value = 'abc1234';
  doc.getElementById('fullBackupConfirm').value = 'abc1234';
  await window.exportFullBackup();
  check('full backup refuses a password below the vault floor and says the range',
    calls.filter(call => call.path === '/api/backup/export').length === exportsBeforeFloor &&
      text('fullBackupStatus').includes('Password must be at least 8 characters and at most 1024 UTF-16 units.'));
  doc.getElementById('fullBackupPassword').value = '😀😀😀😀';
  doc.getElementById('fullBackupConfirm').value = '😀😀😀😀';
  await window.exportFullBackup();
  check('full backup counts Unicode characters, not encoded bytes or UTF-16 units',
    calls.filter(call => call.path === '/api/backup/export').length === exportsBeforeFloor &&
      text('fullBackupStatus').includes('Password must be at least 8 characters'));
  doc.getElementById('fullBackupPassword').value = 'abc12345';
  doc.getElementById('fullBackupConfirm').value = 'abc12345';
  await window.exportFullBackup();
  const floorExport = calls.filter(call => call.path === '/api/backup/export').pop();
  check('full backup accepts an eight-character password',
    JSON.parse(floorExport.options.body).password === 'abc12345' &&
      text('fullBackupStatus').includes('Encrypted backup download started.'));
  window.closeFullBackup();

  /* Key/Session Export: the list comes from saved sessions (reloaded on open),
   * the password must match, tunnel-only keys show the SSH key badge, and
   * only the ticked sessions are sent. */
  const origSessionsList = responses['/api/sessions'].sessions;
  responses['/api/sessions'].sessions = [
    Object.assign({}, origSessionsList[0], {
      has_password: false,
      has_proxy_password: true,
      has_key_passphrase: false,
      has_tunnel_passphrase: true,
      sshboss_public_key_file: 'vaultpub://0123456789abcdef0123456789abcdef',
    }),
    {
      name: 'Workspaces/DualLocal',
      protocol: 'local',
      host: '',
      port: 0,
      username: '',
      local_dir: '/srv/left',
      other_local_dir: '/srv/right',
    },
  ];
  await window.openKeySessionExport();
  check('the export dialog flags proxy/tunnel secrets, public SSH keys, and dual-local directories',
    text('keyExportList').includes('Password') &&
      text('keyExportList').includes('Key password') &&
      text('keyExportList').includes('SSH key') &&
      text('keyExportList').includes('/srv/left ↔ /srv/right'),
    text('keyExportList'));
  responses['/api/sessions'].sessions = [
    Object.assign({}, origSessionsList[0], { tunnel_private_key: 'vaultkey://fedcba9876543210fedcba9876543210' })
  ];
  await window.openKeySessionExport();
  check('the export dialog reloads saved sessions and flags tunnel SSH keys',
    doc.getElementById('keySessionExportModal').classList.contains('open') &&
      doc.getElementById('keyExportList').children.length === 1 &&
      text('keyExportList').includes('GUI/test') &&
      text('keyExportList').includes('SSH key'),
    text('keyExportList'));
  responses['/api/sessions'].sessions = origSessionsList;
  check('the export dialog does not offer plaintext backups',
    !doc.getElementById('keyExportPlainText') && !doc.getElementById('keyExportPassword').disabled);
  doc.getElementById('keyExportPassword').value = 'backup-password';
  doc.getElementById('keyExportPasswordConfirm').value = 'backup-password';
  const exportCalls = () => calls.filter(call => call.path === '/api/vault/export');
  const exportBaseline = exportCalls().length;
  doc.getElementById('keyExportPassword').value = '😀😀😀😀';
  doc.getElementById('keyExportPasswordConfirm').value = '😀😀😀😀';
  await window.exportKeySession();
  check('key/session export counts Unicode characters, not UTF-16 units',
    exportCalls().length === exportBaseline && text('keyExportStatus').includes('Password must be at least 8 characters'));
  doc.getElementById('keyExportPassword').value = 'backup-password';
  doc.getElementById('keyExportPasswordConfirm').value = 'backup-password';
  doc.querySelector('#keyExportList input[type="checkbox"]').checked = false;
  doc.getElementById('keyExportIncludeVaultKeys').checked = false;
  await window.exportKeySession();
  check('an empty selection exports nothing',
    exportCalls().length === exportBaseline &&
      text('keyExportStatus').includes('Select at least one session to export.'),
    text('keyExportStatus'));
  doc.querySelector('#keyExportList input[type="checkbox"]').checked = true;
  doc.getElementById('keyExportIncludeVaultKeys').checked = true;
  doc.getElementById('keyExportPassword').value = 'backup-password';
  doc.getElementById('keyExportPasswordConfirm').value = 'different-password';
  const mismatchBaseline = exportCalls().length;
  await window.exportKeySession();
  check('mismatched passwords refuse to export',
    exportCalls().length === mismatchBaseline &&
      text('keyExportStatus').includes('The backup passwords do not match.'),
    text('keyExportStatus'));
  doc.getElementById('keyExportPasswordConfirm').value = 'backup-password';
  await window.exportKeySession();
  const exportCall = exportCalls().pop();
  const exportPayload = exportCall ? JSON.parse(exportCall.options.body) : {};
  check('a matching export posts the ticked sessions',
    exportPayload.plain_text === false && exportPayload.include_vault_keys === true &&
      exportPayload.password === 'backup-password' &&
      JSON.stringify(exportPayload.sessions) === JSON.stringify(['GUI/test']),
    JSON.stringify(exportPayload));
  check('a finished export names the file and clears the password fields',
    text('keyExportStatus').includes('key_session_2026-11-15_00-00-00.json.aes') &&
      value('keyExportPassword') === '' && value('keyExportPasswordConfirm') === '',
    text('keyExportStatus'));
  window.closeModal('keySessionExportModal');

  /* Key/Session Import: the file is read before anything is listed, the
   * magic bytes tell encrypted from plain without trusting the extension,
   * scan fingerprints prevent stale imports, and ticked sessions (with their
   * merged SSH keys) are imported. */
  await window.openKeySessionImport();
  check('the import dialog opens with everything reset',
    doc.getElementById('keySessionImportModal').classList.contains('open') &&
      value('keyImportPassword') === '' && value('keyImportFile') === '' &&
      doc.getElementById('keyImportList').children.length === 0);
  const scanCalls = () => calls.filter(call => call.path === '/api/vault/scan');
  const sealedFile = new window.File([new Uint8Array([83, 83, 72, 66, 86, 76, 84, 50, 1, 2])], 'backup.json.aes');
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files',
    { value: [sealedFile], configurable: true });
  await window.scanKeySessionBackup();
  check('an encrypted backup without a password explains itself and scans nothing',
    scanCalls().length === 0 &&
      text('keyImportStatus').includes('encrypted backup'),
    text('keyImportStatus'));
  const plainFile = new window.File(['[{"type":"PASSWORD"}]'], 'backup.json',
    { type: 'application/json' });
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files',
    { value: [plainFile], configurable: true });
  await window.scanKeySessionBackup();
  check('the scan lists what the backup holds',
    doc.getElementById('keyImportList').children.length === 2 &&
      text('keyImportList').includes('GUI/test') &&
      text('keyImportList').includes('backup/restored'),
    text('keyImportList'));
  check('the scan flags sessions that already exist',
    text('keyImportList').includes('Already saved'));
  check('the scan reports ignored entries',
    text('keyImportStatus').includes('1'), text('keyImportStatus'));
  const scanCall = scanCalls().pop();
  const scanPayload = scanCall ? JSON.parse(scanCall.options.body) : {};
  check('the scan posts the file and the password it was given',
    typeof scanPayload.data_base64 === 'string' && scanPayload.data_base64.length > 0 &&
      scanPayload.password === '',
    JSON.stringify(scanPayload));
  const importCalls = () => calls.filter(call => call.path === '/api/vault/import');
  const importBaseline = importCalls().length;
  const boxes = doc.querySelectorAll('#keyImportList input[type="checkbox"]');
  boxes[0].checked = false; // skip the one that is already saved
  mockState.confirmResult = false;
  doc.getElementById('keyImportReplace').checked = true;
  await window.importKeySession();
  check('a declined overwrite warning imports nothing',
    importCalls().length === importBaseline &&
      confirmMessages[confirmMessages.length - 1].includes('overwritten'),
    confirmMessages[confirmMessages.length - 1]);
  mockState.confirmResult = true;
  doc.getElementById('keyImportReplace').checked = false;
  const mutatedFile = new window.File(['[{"type":"PASSWORD","changed":1}]'], 'backup.json',
    { type: 'application/json' });
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files',
    { value: [mutatedFile], configurable: true });
  await window.importKeySession();
  check('changing the backup file after scan refuses import until re-read',
    importCalls().length === importBaseline &&
      text('keyImportStatus').includes('changed since it was read'),
    text('keyImportStatus'));
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files',
    { value: [plainFile], configurable: true });
  doc.getElementById('sshKeyVaultModal').classList.add('open');
  const keyPickerCallsBefore = calls.filter(call => call.path === '/api/vault/keys').length;
  await window.importKeySession();
  const keyPickerCallsAfter = calls.filter(call => call.path === '/api/vault/keys').length;
  doc.getElementById('sshKeyVaultModal').classList.remove('open');
  const keyImportCall = importCalls().pop();
  const keyImportPayload = keyImportCall ? JSON.parse(keyImportCall.options.body) : {};
  check('importing posts only the ticked sessions and the scan fingerprint',
    JSON.stringify(keyImportPayload.sessions) === JSON.stringify(['backup/restored']) &&
      keyImportPayload.fingerprint === 'b'.repeat(64) &&
      keyImportPayload.replace === false,
    JSON.stringify(keyImportPayload));
  check('a finished import reports what happened, reloads saved sessions, and refreshes open key pickers',
    text('keyImportStatus').includes('Imported 1 session(s)') &&
      calls.filter(call => call.path === '/api/sessions').length > 0 &&
      keyPickerCallsAfter > keyPickerCallsBefore,
    text('keyImportStatus'));
  window.closeModal('keySessionImportModal');

  // Replacing a selected session must also replace the key in the form: the
  // Connect action submits that form, not just the freshly reloaded list.
  const beforeReplacement = responses['/api/sessions'].sessions;
  window.fillSiteForm({ name: 'GUI/test', protocol: 'sftp', host: 'old.example', port: 22,
    username: 'old-user', keyfile: 'vaultkey://old' });
  responses['/api/sessions'].sessions = [{ name: 'GUI/test', protocol: 'sftp', host: 'new.example',
    port: 22, username: 'new-user', keyfile: 'vaultkey://restored' }];
  await window.openKeySessionImport();
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files', { value: [plainFile], configurable: true });
  await window.scanKeySessionBackup();
  const replacementBoxes = doc.querySelectorAll('#keyImportList input[type="checkbox"]');
  replacementBoxes[1].checked = false;
  doc.getElementById('keyImportReplace').checked = true;
  await window.importKeySession();
  check('replacing the selected session refreshes the connection form and its imported key',
    value('siteHost') === 'new.example' && value('siteUser') === 'new-user' &&
      window.currentSiteForm().keyfile === 'vaultkey://restored');
  responses['/api/sessions'].sessions = beforeReplacement;
  window.closeModal('keySessionImportModal');
  mockState.keyOnlyScan = true;
  await window.openKeySessionImport();
  Object.defineProperty(doc.getElementById('keyImportFile'), 'files', { value: [plainFile], configurable: true });
  await window.scanKeySessionBackup();
  check('a key-only backup displays its key count', text('keyImportVaultKeys').includes('1'), text('keyImportVaultKeys'));
  doc.getElementById('sshKeyVaultModal').classList.add('open');
  const keyOnlyPickerBefore = calls.filter(call => call.path === '/api/vault/keys').length;
  const keyOnlyImportBefore = importCalls().length;
  await window.importKeySession();
  check('a key-only backup imports and refreshes the key picker',
    importCalls().length === keyOnlyImportBefore + 1 &&
      JSON.parse(importCalls().at(-1).options.body).sessions.length === 0 &&
      calls.filter(call => call.path === '/api/vault/keys').length > keyOnlyPickerBefore);
  doc.getElementById('sshKeyVaultModal').classList.remove('open');
  window.closeModal('keySessionImportModal');
  mockState.keyOnlyScan = false;

  /* Preferences: the defaults come from the backend, a save posts the whole
   * document, and the confirmation switches reach the copy and delete paths. */
  await window.openPreferences();
  check('the preferences dialog opens with the stored values',
    doc.getElementById('preferencesModal').classList.contains('open') &&
      value('prefTransfer') === '' && value('prefFilemask') === '*.txt',
    value('prefTransfer') + ' / ' + value('prefFilemask'));
  doc.getElementById('prefConfirmOverwrite').checked = false;
  doc.getElementById('prefSpeed').value = '128';
  await window.savePreferences();
  const prefSave = calls.filter(call => call.path === '/api/preferences' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').pop();
  const prefPayload = prefSave ? JSON.parse(prefSave.options.body) : {};
  check('saving preferences posts the whole document',
    prefPayload.action === 'save' &&
      prefPayload.preferences.confirm_overwrite === false &&
      prefPayload.preferences.speed === 128 &&
      prefPayload.preferences.transfer === 'binary',
    JSON.stringify(prefPayload));
  check('a saved preference is the default the transfer dialog shows',
    (window.openTransferSettings(), value('transferSpeed') === '128'),
    value('transferSpeed'));
  window.closeModal('transferModal');

  /* A resume threshold is stored as a number of KiB, which is not one of the
   * select's own values: opening the dialog has to show it as "resume above
   * a size" with the number in the field, and saving must keep it rather
   * than write the empty option back over it. */
  const storedPreferences = responses['/api/preferences'].preferences;
  responses['/api/preferences'].preferences =
    Object.assign({}, storedPreferences, { resumesupport: '2048' });
  await window.loadTransferSettings();
  window.openTransferSettings();
  check('a numeric resume threshold opens as the size option',
    value('transferResumeSupport') === 'size' && value('transferResumeSize') === '2048',
    value('transferResumeSupport') + ' / ' + value('transferResumeSize'));
  check('the resume size field is shown for a stored threshold',
    window.document.getElementById('transferResumeSizeRow').style.display === 'flex',
    window.document.getElementById('transferResumeSizeRow').style.display);
  await window.saveTransferSettings();
  const thresholdSave = calls.filter(call => call.path === '/api/preferences' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').pop();
  const thresholdPayload = thresholdSave ? JSON.parse(thresholdSave.options.body) : {};
  check('saving the dialog keeps the resume threshold',
    thresholdPayload.preferences &&
      thresholdPayload.preferences.resumesupport === '2048',
    JSON.stringify(thresholdPayload.preferences));
  responses['/api/preferences'].preferences = storedPreferences;
  await window.loadTransferSettings();
  window.closeModal('transferModal');
  await window.resetPreferences();
  const prefReset = calls.filter(call => call.path === '/api/preferences' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').pop();
  check('restoring the defaults asks the backend to reset them',
    prefReset && JSON.parse(prefReset.options.body).action === 'reset');

  /* Cleanup: the list is the data this client stores, only ticked entries
   * are removed, and a location that is gone cannot be ticked or removed. */
  await window.openCleanup();
  const cleanupBoxes = () =>
    Array.from(doc.querySelectorAll('#cleanupList input[type="checkbox"]'));
  check('the cleanup dialog lists every stored location',
    doc.getElementById('cleanupModal').classList.contains('open') &&
      cleanupBoxes().length === 2 &&
      text('cleanupList').includes('/tmp/cfg/sessions.ini') &&
      text('cleanupList').includes('Stored sessions') &&
      !text('cleanupList').includes('undefined'),
    text('cleanupList'));
  check('a location that is not there cannot be ticked',
    cleanupBoxes()[0].checked === true && cleanupBoxes()[1].disabled === true);
  window.toggleCleanupAll();
  check('check all clears the ticked locations first',
    cleanupBoxes()[0].checked === false);
  window.toggleCleanupAll();
  mockState.confirmResult = true;
  await window.runCleanup();
  const cleanupCall = calls.filter(call => call.path === '/api/cleanup' &&
    (call.options.method || 'GET').toUpperCase() === 'POST').pop();
  const cleanupPayload = cleanupCall ? JSON.parse(cleanupCall.options.body) : {};
  check('removing stored data posts the ticked ids and a confirmation',
    cleanupPayload.confirm === true &&
      JSON.stringify(cleanupPayload.ids) === JSON.stringify(['sessions']),
    JSON.stringify(cleanupPayload));
  check('a removed location stays listed but can no longer be ticked',
    cleanupBoxes()[0].disabled === true && text('cleanupStatus').length > 0,
    text('cleanupStatus'));
  window.closeModal('cleanupModal');

  /* Copy between two servers: the dialog lists the other sessions, a copy
   * inside the current session is direct, and any other target is a local
   * copy that is queued as a job. */
  window.focusPane('remote');
  doc.getElementById('remoteFileList').children[0]
    .dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
  await window.openRemoteTransfer();
  check('the copy dialog lists the other sessions as targets',
    doc.getElementById('remoteTransferModal').classList.contains('open') &&
      doc.getElementById('remoteTransferTarget').options.length === 2 &&
      text('remoteTransferTarget').includes('(this session)'),
    text('remoteTransferTarget'));
  check('the copy dialog starts at the current directory and mask',
    value('remoteTransferDirectory') === '/tmp/slowremote' &&
      value('remoteTransferMask') === '*.txt',
    value('remoteTransferDirectory') + ' / ' + value('remoteTransferMask'));
  check('a copy inside the current session is done by the server',
    text('remoteTransferHint').includes('done by the server') &&
      !text('remoteTransferHint').includes('temporary local download'),
    text('remoteTransferHint'));
  doc.getElementById('remoteTransferTarget').value = 'tab:2';
  window.remoteTransferTargetChanged();
  check('another session is copied through a temporary directory',
    text('remoteTransferHint').includes('temporary local download'),
    text('remoteTransferHint'));
  await window.runRemoteTransfer();
  const remoteCopy = calls.filter(call => call.path === '/api/remote/transfer').pop();
  const remoteCopyPayload = remoteCopy ? JSON.parse(remoteCopy.options.body) : {};
  check('the copy posts the target, the directory and the mask',
    remoteCopyPayload.tab === 1 && remoteCopyPayload.target === 'tab:2' &&
      remoteCopyPayload.directory === '/tmp/slowremote' &&
      remoteCopyPayload.filemask === '*.txt' &&
      JSON.stringify(remoteCopyPayload.names) === JSON.stringify(['keep.txt']),
    JSON.stringify(remoteCopyPayload));

  /* Properties: every selected entry is read at once, and the dialog can
   * change the rights of the whole selection from the same place. */
  await window.openProperties();
  check('the properties dialog names every selected entry',
    doc.getElementById('propertiesModal').classList.contains('open') &&
      text('propertiesBody').includes('/tmp/slowremote/keep.txt') &&
      text('propertiesBody').includes('Owner'),
    text('propertiesBody'));
  check('the properties dialog offers a rights editor',
    doc.getElementById('propertiesMode') !== null);
  doc.getElementById('propertiesMode').value = '640';
  await window.applyPropertiesRights('remote', ['keep.txt']);
  const rightsCall = calls.filter(call => call.path === '/api/remote/rights').pop();
  const rightsPayload = rightsCall ? JSON.parse(rightsCall.options.body) : {};
  check('changing the rights posts the mode for the entry',
    rightsPayload.mode === '640' &&
      JSON.stringify(rightsPayload.names) === JSON.stringify(['keep.txt']),
    JSON.stringify(rightsPayload));
  window.closeModal('propertiesModal');

  /* Regression checks: desktop dragover on local pane, opening a local file
   * entry in the editor, and Save As refreshing baseMtime. */
  const localDesktopDt = { files: [desktopFile], types: ['Files'], dropEffect: '' };
  const localDesktopOver = { dataTransfer: localDesktopDt,
    preventDefault() { this.prevented = true; } };
  window.dragOverPane('local', localDesktopOver);
  check('dragover accepts a desktop file on the local pane too',
    localDesktopOver.prevented === true && localDesktopDt.dropEffect === 'copy');
  await window.openEntry('local', { name: 'a.txt', is_dir: false });
  check('opening a local file entry loads it in the editor',
    doc.getElementById('editorModal').classList.contains('open'));
  window.closeModal('editorModal');

};

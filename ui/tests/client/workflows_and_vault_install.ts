import type { ClientHarness, InvokeArgs, JsonBody, StubCall } from './harness.ts';
import type { PageElement } from '../support/page.ts';

export default async function runSuite(ctx: ClientHarness) {
  const {
    html,
    LOCAL_ENTRIES, responses,
    calls, confirmMessages,
    mockState, window, wait,
    check, errorLog, lastLogLine,
    doc,
  } = ctx;
  const { LOCAL_DIRS, REMOTE_DIRS } = mockState;
  {
    // 7. Properties visual POSIX permissions matrix, recursive chmod, and directory size calculation.
    const origInvokeProps = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/remote/properties') {
        const bodyObj = typeof args.envelope.body === 'string' ? JSON.parse(args.envelope.body) : (args.envelope.body || {});
        calls.push({ path: args.envelope.path, options: { method: 'POST', body: JSON.stringify(bodyObj) } });
        if (bodyObj.calculate_size) {
          return {
            status: 200,
            payload: {
              success: true,
              properties: [{
                name: 'subdir', path: '/tmp/slowremote/subdir', is_dir: true,
                size: 0, mode: 0o755, permissions: 'drwxr-xr-x',
                total_size: 20480, file_count: 5, dir_count: 2, truncated: false
              }]
            }
          };
        }
        return {
          status: 200,
          payload: {
            success: true,
            properties: [{
              name: 'subdir', path: '/tmp/slowremote/subdir', is_dir: true,
              size: 0, mode: 0o755, permissions: 'drwxr-xr-x', owner: '1000', group: '1000'
            }]
          }
        };
      }
      return origInvokeProps(cmd, args);
    };
    const wfState = window.eval('state');
    // A tab ID is captured by a closure, never concatenated into JS/HTML.
    const safeTabs = wfState.tabs, safeActive = wfState.activeTab;
    wfState.tabs = [{ id: '1)\" onmouseover=\"window.__tabPwned=1', name: '<img src=x onerror=alert(1)>', connected: false }];
    wfState.activeTab = null;
    window.renderTabs();
    check('tab labels and identifiers cannot inject executable markup',
      !doc.querySelector('#tabStrip img, #tabStrip [onmouseover]') &&
      doc.getElementById('tabStrip').textContent.includes('<img src=x onerror=alert(1)>'));
    const strip = doc.getElementById('tabStrip');
    strip.scrollLeft = 37;
    window.renderTabs();
    check('refreshing session tabs preserves the horizontal scroll position', strip.scrollLeft === 37);
    strip.querySelector('.tab-close').focus();
    window.renderTabs();
    const closeButton = strip.querySelector('.tab-close');
    check('refreshing session tabs preserves close-button focus', doc.activeElement === closeButton);
    check('session close control is a named keyboard-accessible button',
      closeButton.tagName === 'BUTTON' && closeButton.type === 'button' &&
      closeButton.getAttribute('aria-label')!.includes('<img src=x onerror=alert(1)>'));
    const closeCount = calls.length;
    responses['/api/tabs/close'] = { success: false, error: 'test refusal' };
    closeButton.click();
    await wait(10);
    check('session close control closes its own tab without selecting it',
      calls.slice(closeCount).some(call => call.path === '/api/tabs/close' &&
        JSON.parse(call.options.body).tab === '1)\" onmouseover=\"window.__tabPwned=1') &&
      !calls.slice(closeCount).some(call => call.path === '/api/tabs/select'));
    delete responses['/api/tabs/close'];
    wfState.tabs = safeTabs; wfState.activeTab = safeActive;
    window.renderTabs();
    const savedWfRemoteEntries = wfState.remote.entries.slice();
    const savedWfRemoteSel = new Set(wfState.remote.selection);
    const savedWfTabs = wfState.tabs.slice();
    const savedWfActiveTab = wfState.activeTab;
    wfState.tabs = [{ id: 'tab-wf-remote', name: 'wf-sftp', protocol: 'sftp', connected: true, is_local: false }];
    wfState.activeTab = 'tab-wf-remote';
    wfState.remote.path = '/tmp/slowremote';
    wfState.remote.entries = [
      { name: 'subdir', is_dir: true, size: 0, permissions: 'drwxr-xr-x', mtime: 1791875271 },
      { name: 'notes.txt', is_dir: false, size: 42, permissions: '-rw-r--r--', mtime: 1791875271 }
    ];
    wfState.remote.selection = new Set(['subdir']);
    window.focusPane('remote');
    await window.openProperties();
    check('Properties dialog renders POSIX rights matrix and recursive checkbox for directories',
      !!doc.getElementById('propertiesRightsMatrix') &&
      !!doc.getElementById('propertiesRecursive') &&
      doc.getElementById('propertiesMode').value === '755' &&
      doc.getElementById('propRight_ur').checked &&
      !doc.getElementById('propRight_gw').checked);
    doc.getElementById('propRight_gw').checked = true;
    doc.getElementById('propRight_gw').dispatchEvent(new window.Event('change', { bubbles: true }));
    doc.getElementById('propRight_suid').checked = true;
    doc.getElementById('propRight_suid').dispatchEvent(new window.Event('change', { bubbles: true }));
    check('Toggling permission checkboxes updates #propertiesMode octal value including special bits',
      doc.getElementById('propertiesMode').value === '4775');
    doc.getElementById('propertiesMode').value = '0750';
    doc.getElementById('propertiesMode').dispatchEvent(new window.Event('input', { bubbles: true }));
    check('Typing octal mode into #propertiesMode syncs checkboxes two-way',
      !doc.getElementById('propRight_suid').checked &&
      !doc.getElementById('propRight_gw').checked &&
      !doc.getElementById('propRight_or').checked &&
      doc.getElementById('propRight_gr').checked);
    const calcBtn = doc.querySelector('#propertiesBody .prop-calc-size-btn');
    calcBtn.click();
    await new Promise(resolve => setTimeout(resolve, 40));
    check('Calculate size button fetches recursive directory totals and updates Properties table',
      doc.querySelector('#propertiesBody .prop-size-text').textContent.includes('5 files, 2 folders') &&
      doc.getElementById('propBytes_0').textContent === '20480');
    responses['/api/remote/chmod'] = { success: true };
    doc.getElementById('propertiesRecursive').checked = true;
    const rightsApplyButton = Array.from(doc.querySelectorAll('#propertiesBody button'))
      .find(button => button.textContent === 'Change rights')!;
    check('Properties Change rights control uses a listener instead of an onclick property',
      !!rightsApplyButton && rightsApplyButton.onclick === null);
    rightsApplyButton.click();
    await wait(40);
    const recRightsBody = JSON.parse(calls.filter(c => c.path === '/api/remote/chmod').pop()!.options.body);
    check('applyPropertiesRights forwards recursive=true when #propertiesRecursive is checked',
      recRightsBody.recursive === true && recRightsBody.permissions === '0750');
    window.closeModal('propertiesModal');
    window.__TAURI_INTERNALS__.invoke = origInvokeProps;

    // 8. Selective Synchronize preview checkboxes + transfer options.
    const prevSyncPreview = responses['/api/sync/preview'];
    const prevSyncRun = responses['/api/sync/run'];
    responses['/api/sync/preview'] = {
      success: true,
      plan: {
        summary: { upload: 1, 'delete-remote': 2 },
        items: [
          { action: 'upload', path: 'fresh.txt', is_dir: false, size: 10, reason: 'New local file' },
          { action: 'delete-remote', path: 'obsolete_dir', is_dir: true, size: 0, reason: 'Deleted locally' },
          { action: 'delete-remote', path: 'obsolete_dir/keep.txt', is_dir: false, size: 5, reason: 'Deleted locally' }
        ]
      }
    };
    responses['/api/sync/run'] = { success: true, task_id: 99 };
    window.openSynchronize();
    doc.getElementById('syncTransferMode').value = 'ascii';
    doc.getElementById('syncSpeed').value = '256';
    doc.getElementById('syncPreserveTime').checked = false;
    await window.previewSynchronization();
    const syncBoxes = doc.querySelectorAll('#syncPreview .sync-item-check');
    const syncSelectAll = doc.querySelector('#syncSummary .plan-select-bar button:first-child');
    const syncClearAll = doc.querySelector('#syncSummary .plan-select-bar button:last-child');
    check('Synchronize preview renders listener-backed Select all / Clear all controls',
      syncBoxes.length === 3 && !!syncSelectAll && !!syncClearAll &&
      !syncSelectAll.hasAttribute('onclick') && !syncClearAll.hasAttribute('onclick'));
    syncClearAll.click();
    const allCleared = [...syncBoxes].every(box => !box.checked);
    syncSelectAll.click();
    check('Synchronize preview bulk controls update selected items without inline code',
      allCleared && [...syncBoxes].every(box => box.checked));
    // Uncheck obsolete_dir/keep.txt -> parent obsolete_dir delete-remote must also be excluded.
    syncBoxes[2].checked = false;
    syncBoxes[2].dispatchEvent(new window.Event('change', { bubbles: true }));
    check('Unchecking a child item also prevents deleting its parent directory in sync preview',
      !syncBoxes[1].checked && syncBoxes[0].checked &&
      doc.querySelectorAll('#syncPreview .plan-item.excluded').length === 2);
    const origConfirmSync = window.confirm;
    window.confirm = () => true;
    await window.runSynchronization();
    window.confirm = origConfirmSync;
    const syncRunBody = JSON.parse(calls.filter(c => c.path === '/api/sync/run').pop()!.options.body);
    check('runSynchronization forwards transfer options and excluded_paths',
      syncRunBody.transfer === 'ascii' &&
      syncRunBody.speed === 256 &&
      syncRunBody.preserve_time === false &&
      Array.isArray(syncRunBody.excluded_paths) &&
      syncRunBody.excluded_paths.includes('obsolete_dir/keep.txt') &&
      syncRunBody.excluded_paths.includes('obsolete_dir'));
    responses['/api/sync/preview'] = prevSyncPreview;
    responses['/api/sync/run'] = prevSyncRun;

    // 9. Keep Up to Date extended options.
    responses['/api/transfer/keepuptodate'] = { success: true, task_id: 100 };
    window.openKeepUpToDate();
    doc.getElementById('kudTransferMode').value = 'ascii';
    doc.getElementById('kudSpeed').value = '512';
    doc.getElementById('kudPreserveTime').checked = false;
    doc.getElementById('kudDelete').checked = true;
    doc.getElementById('kudContinueOnError').checked = true;
    await window.startKeepUpToDate();
    const kudBody = JSON.parse(calls.filter(c => c.path === '/api/transfer/keepuptodate').pop()!.options.body);
    check('startKeepUpToDate forwards transfer, speed, preserve_time, delete, and continue_on_error',
      kudBody.transfer === 'ascii' &&
      kudBody.speed === 512 &&
      kudBody.preserve_time === false &&
      kudBody.delete === true &&
      kudBody.continue_on_error === true);

    // 10. Site Manager extended S3, FTP, and TLS controls.
    window.fillSiteForm({
      name: 'MinIO Internal',
      protocol: 's3',
      host: 'minio.internal',
      port: 80,
      s3_protocol: '0',
      s3_multipart_threshold: '33554432',
      s3_min_part_size: '8388608',
      s3_token_refresh: 'sts',
      s3_token_refresh_duration_secs: '3600',
      s3_sts_endpoint: 'https://sts.example.test',
      has_s3_sts_credentials: true,
      s3_request_payer: '1',
      ftp_force_pasv_ip: '2',
      ftp_use_mlsd: '2',
      ftp_account: 'billing',
      tls_certificate_key_file: '/etc/ssl/private/client.key',
      ca_certificate_dir: '/etc/ssl/certs'
    });
    check('fillSiteForm populates S3 HTTP, human-formatted multipart sizes, FTP PASV IP/3-state MLSD/ACCT, and TLS paths',
      doc.getElementById('siteS3Protocol').value === '0' &&
      doc.getElementById('sitePort').value === '80' &&
      doc.getElementById('siteS3MultipartThreshold').value === '32M' &&
      doc.getElementById('siteS3MinPartSize').value === '8M' &&
      doc.getElementById('siteS3TokenRefresh').value === 'sts' &&
      doc.getElementById('siteS3TokenRefreshDuration').value === '3600' &&
      doc.getElementById('siteS3StsEndpoint').value === 'https://sts.example.test' &&
      doc.getElementById('siteS3StsCredentialsHint').style.display !== 'none' &&
      doc.getElementById('siteS3RequestPayer').checked === true &&
      doc.getElementById('siteFtpPasvIp').value === '2' &&
      doc.getElementById('siteFtpMlsd').value === '2' &&
      doc.getElementById('siteFtpAccount').value === 'billing' &&
      doc.getElementById('siteTlsKey').value === '/etc/ssl/private/client.key' &&
      doc.getElementById('siteCaCertDir').value === '/etc/ssl/certs');
    doc.getElementById('siteS3Protocol').value = '1';
    window.siteS3ProtocolChanged();
    const s3FormOut = window.currentSiteForm();
    check('siteS3ProtocolChanged switches default port 80->443 and currentSiteForm serializes all extended fields',
      s3FormOut.port === 443 &&
      s3FormOut.s3_protocol === '1' &&
      s3FormOut.s3_multipart_threshold === '32M' &&
      s3FormOut.s3_min_part_size === '8M' &&
      s3FormOut.s3_token_refresh === 'sts' &&
      s3FormOut.s3_token_refresh_duration_secs === '3600' &&
      s3FormOut.s3_sts_endpoint === 'https://sts.example.test' &&
      s3FormOut.s3_request_payer === true &&
      s3FormOut.ftp_force_pasv_ip === '2' &&
      s3FormOut.ftp_use_mlsd === '2' &&
      s3FormOut.ftp_account === 'billing' &&
      s3FormOut.tls_certificate_key_file === '/etc/ssl/private/client.key' &&
      s3FormOut.ca_certificate_dir === '/etc/ssl/certs');

    // 11. Custom Commands description, apply_to_directories, fileless run, and pane context menu button.
    check('#paneContextMenu includes #paneCtxCustomCmdBtn', !!doc.getElementById('paneCtxCustomCmdBtn'));
    const origInvokeCmd = window.__TAURI_INTERNALS__.invoke;
    let savedCmdList = [
      { name: 'PrintPWD', command: 'pwd', description: 'Show remote working dir', scope: 'remote', apply_to_directories: false },
      { name: 'HashFiles', command: 'sha256sum {file}', description: 'Digest files only', scope: 'remote', apply_to_directories: false }
    ];
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/custom-commands') {
        const b = typeof args.envelope.body === 'string' ? JSON.parse(args.envelope.body) : (args.envelope.body || {});
        if (b.action === 'list' || b.action === 'save' || b.action === 'run') {
          calls.push({ path: args.envelope.path, options: { method: 'POST', body: JSON.stringify(b) } });
        }
        if (b.action === 'list') {
          return { status: 200, payload: { success: true, commands: savedCmdList } };
        }
        if (b.action === 'save') {
          savedCmdList = [{ name: b.name, command: b.command, description: b.description, scope: b.scope, apply_to_directories: b.apply_to_directories }];
          return { status: 200, payload: { success: true, commands: savedCmdList } };
        }
        if (b.action === 'run') {
          return { status: 200, payload: { success: true, output: '/tmp/slowremote\n' } };
        }
      }
      return origInvokeCmd(cmd, args);
    };
    window.focusPane('remote');
    wfState.remote.entries = [
      { name: 'subdir', is_dir: true, size: 0, permissions: 'drwxr-xr-x', mtime: 1791875271 },
      { name: 'notes.txt', is_dir: false, size: 42, permissions: '-rw-r--r--', mtime: 1791875271 }
    ];
    wfState.remote.selection = new Set();
    await window.openCustomCommands();
    check('Custom commands list renders command descriptions',
      doc.getElementById('customCommandsList').textContent.includes('Show remote working dir'));
    window.selectCustomCommand(0);
    const origConfirmCmd = window.confirm;
    window.confirm = () => true;
    await window.runCustomCommand();
    const pwdRunCall = JSON.parse(calls.filter(c => c.path === '/api/custom-commands').pop()!.options.body);
    check('Fileless custom command runs even with empty selection',
      pwdRunCall.action === 'run' && pwdRunCall.name === 'PrintPWD' && Array.isArray(pwdRunCall.filenames) && pwdRunCall.filenames.length === 0);
    // Select both 'subdir' and 'notes.txt' and run 'HashFiles' (apply_to_directories=false).
    wfState.remote.entries = [
      { name: 'subdir', is_dir: true, size: 0, permissions: 'drwxr-xr-x', mtime: 1791875271 },
      { name: 'notes.txt', is_dir: false, size: 42, permissions: '-rw-r--r--', mtime: 1791875271 }
    ];
    wfState.remote.selection = new Set(['subdir', 'notes.txt']);
    window.selectCustomCommand(1);
    await window.runCustomCommand();
    window.confirm = origConfirmCmd;
    const hashRunCall = JSON.parse(calls.filter(c => c.path === '/api/custom-commands').pop()!.options.body);
    check('Custom command with apply_to_directories=false filters out directories from selection',
      hashRunCall.action === 'run' && hashRunCall.name === 'HashFiles' && JSON.stringify(hashRunCall.filenames) === JSON.stringify(['notes.txt']));
    doc.getElementById('customCmdDescription').value = 'Updated desc';
    doc.getElementById('customCmdDirs').checked = true;
    await window.saveCustomCommand();
    const saveCmdCall = JSON.parse(calls.filter(c => c.path === '/api/custom-commands').pop()!.options.body);
    check('saveCustomCommand persists description and apply_to_directories',
      saveCmdCall.description === 'Updated desc' && saveCmdCall.apply_to_directories === true);
    window.closeModal('customCommandsModal');
    window.__TAURI_INTERNALS__.invoke = origInvokeCmd;
    wfState.remote.entries = savedWfRemoteEntries;
    wfState.remote.selection = savedWfRemoteSel;
    wfState.tabs = savedWfTabs;
    wfState.activeTab = savedWfActiveTab;

    // 12. SSH Host Keys Manager (`/api/hostkeys` list, add, delete).
    const origInvokeHk = window.__TAURI_INTERNALS__.invoke;
    let mockHostKeys = [{
      host_port: 'bastion.example.test@22',
      host: 'bastion.example.test',
      port: 22,
      key_type: 'ssh-ed25519',
      fingerprint: 'SHA256:BastionKey1',
      pin: 'ssh-ed25519 SHA256:BastionKey1'
    }];
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope) {
        const p = args.envelope.path || '';
        const m = String(args.envelope.method || 'GET').toUpperCase();
        const b = typeof args.envelope.body === 'string' ? JSON.parse(args.envelope.body) : (args.envelope.body || {});
        if (p === '/api/hostkeys') {
          calls.push({ path: p, options: { method: m, body: JSON.stringify(b) } });
          if (m === 'GET') {
            return { status: 200, payload: { success: true, entries: mockHostKeys } };
          }
          if (b.action === 'add') {
            mockHostKeys.push({
              host_port: b.host.toLowerCase() + '@' + b.port,
              host: b.host.toLowerCase(),
              port: b.port,
              key_type: b.key_type,
              fingerprint: b.fingerprint,
              pin: b.key_type + ' ' + b.fingerprint
            });
            return { status: 200, payload: { success: true, entries: mockHostKeys } };
          }
          if (b.action === 'delete') {
            mockHostKeys = mockHostKeys.filter(e => !(e.host_port === b.host_port && e.key_type === b.key_type));
            return { status: 200, payload: { success: true, entries: mockHostKeys } };
          }
        }
        if (p === '/api/session/url' && m === 'POST') {
          calls.push({ path: p, options: { method: m, body: JSON.stringify(b) } });
          return {
            status: 200,
            payload: {
              success: true,
              session: {
                name: 'app.example.test',
                protocol: 'ftpes',
                host: 'app.example.test',
                port: 2121,
                username: 'deploy',
                password: 'url-secret',
                has_password: true,
                initial_dir: '/var/www',
                ftps: 'explicit'
              }
            }
          };
        }
      }
      return origInvokeHk(cmd, args);
    };
    await window.openHostKeysManager();
    check('SSH Host Keys modal renders cached host keys',
      doc.getElementById('hostKeysModal').classList.contains('open') &&
      doc.getElementById('hostKeysList').textContent.includes('bastion.example.test:22') &&
      doc.getElementById('hostKeysList').textContent.includes('SHA256:BastionKey1'));
    doc.getElementById('hostKeyAddHost').value = 'Web.Example.Test';
    doc.getElementById('hostKeyAddPort').value = '2222';
    doc.getElementById('hostKeyAddType').value = 'ecdsa-sha2-nistp256';
    doc.getElementById('hostKeyAddFingerprint').value = 'SHA256:WebFp99';
    await window.addCachedHostKey();
    check('Adding a cached SSH host key updates the rendered list',
      doc.getElementById('hostKeysList').children.length === 2 &&
      doc.getElementById('hostKeysList').textContent.includes('web.example.test:2222'));
    const origConfirmHk = window.confirm;
    window.confirm = () => true;
    await window.deleteCachedHostKey(mockHostKeys[0]);
    window.confirm = origConfirmHk;
    check('Deleting a cached SSH host key removes it from the list',
      doc.getElementById('hostKeysList').children.length === 1 &&
      !doc.getElementById('hostKeysList').textContent.includes('bastion.example.test'));
    window.closeModal('hostKeysModal');

    // 13. Paste / Open Session URL loads parsed settings into Site Manager.
    window.openPasteSessionUrl();
    doc.getElementById('pasteSessionUrlInput').value = 'ftpes://deploy:url-secret@app.example.test:2121/var/www';
    await window.loadPastedUrlIntoSiteManager();
    check('loadPastedUrlIntoSiteManager populates Site Manager from POST /api/session/url',
      doc.getElementById('siteModal').classList.contains('open') &&
      doc.getElementById('siteProtocol').value === 'ftpes' &&
      doc.getElementById('siteHost').value === 'app.example.test' &&
      doc.getElementById('sitePort').value === '2121' &&
      doc.getElementById('siteUser').value === 'deploy' &&
      doc.getElementById('sitePass').value === 'url-secret' &&
      doc.getElementById('siteRemoteDir').value === '/var/www');
    window.closeModal('siteModal');
    window.__TAURI_INTERNALS__.invoke = origInvokeHk;

    // A native launch URL is offered for review, never connected implicitly.
    let launchCalls = 0;
    let pendingUrl: string | null = 'sftp://alice:launch-secret@example.test/path%20name';
    const beforeLaunchInvoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_take_launch_url') { launchCalls++; const url = pendingUrl; pendingUrl = null; return url; }
      return beforeLaunchInvoke(cmd, args);
    };
    // Ignore unrelated dialogs left by other fixture cases.
    doc.querySelectorAll('.modal-overlay.open').forEach(el => el.classList.remove('open'));
    window.openModal('helpModal');
    await window.checkNativeLaunchUrl();
    check('native launch URL waits while another dialog is open', launchCalls === 0);
    window.closeModal('helpModal');
    await window.checkNativeLaunchUrl();
    check('native launch URL opens review without connecting',
      launchCalls === 1 && doc.getElementById('sessionUrlModal').classList.contains('open') &&
      doc.getElementById('pasteSessionUrlInput').value === 'sftp://alice:launch-secret@example.test/path%20name' &&
      !doc.getElementById('siteModal').classList.contains('open'));
    window.closeModal('sessionUrlModal');
    window.__TAURI_INTERNALS__.invoke = beforeLaunchInvoke;

    // An Android ACTION_VIEW deep link reaches the same review, never a
    // connection: the page used to skip the take on the android platform,
    // before the host had a launch-URL command to answer it (audit C8).
    const origHostCapabilities = window.SSHBossCore.hostCapabilities;
    window.SSHBossCore.hostCapabilities = (opts = {}) => ({ ...origHostCapabilities(opts), platform: 'android' });
    let androidPendingUrl: string | null = 'sftp://carol@example.test/dir';
    let androidLaunchCalls = 0;
    const beforeAndroidLaunchInvoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_take_launch_url') { androidLaunchCalls++; const url = androidPendingUrl; androidPendingUrl = null; return url; }
      return beforeAndroidLaunchInvoke(cmd, args);
    };
    doc.querySelectorAll('.modal-overlay.open').forEach(el => el.classList.remove('open'));
    await window.checkNativeLaunchUrl();
    check('android deep link opens review without connecting',
      androidLaunchCalls === 1 && doc.getElementById('sessionUrlModal').classList.contains('open') &&
      doc.getElementById('pasteSessionUrlInput').value === 'sftp://carol@example.test/dir' &&
      !doc.getElementById('siteModal').classList.contains('open'));
    window.closeModal('sessionUrlModal');
    window.__TAURI_INTERNALS__.invoke = beforeAndroidLaunchInvoke;
    window.SSHBossCore.hostCapabilities = origHostCapabilities;

    // 14. New file (`newFilePrompt`) with `create_only: true` + Local `Save as` (`saveEditorFileAs`).
    const origInvokeEdit = window.__TAURI_INTERNALS__.invoke;
    let localSaveCalls: JsonBody[] = [];
    let simulateExistsOnce = true;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/local/save') {
        const b = typeof args.envelope.body === 'string' ? JSON.parse(args.envelope.body) : (args.envelope.body || {});
        localSaveCalls.push(b);
        if (b.create_only && simulateExistsOnce) {
          simulateExistsOnce = false;
          return { status: 409, payload: { success: false, exists: true, error: 'A file with that name already exists.' } };
        }
        return { status: 200, payload: { success: true, info: { size: (b.content || '').length, mtime: 1791875300, mtime_ns: '1791875300000000000' } } };
      }
      return origInvokeEdit(cmd, args);
    };
    const origPromptEdit = window.prompt;
    const origConfirmEdit = window.confirm;
    wfState.local.path = '/tmp/slowlocal';
    window.prompt = () => 'fresh_note.txt';
    await window.newFilePrompt('local');
    check('newFilePrompt opens editor in new-file mode with Reload hidden and Save As visible',
      doc.getElementById('editorModal').classList.contains('open') &&
      wfState.editor.isNew === true &&
      wfState.editor.path === '/tmp/slowlocal/fresh_note.txt' &&
      doc.getElementById('editorReloadBtn').style.display === 'none' &&
      doc.getElementById('editorSaveAsBtn').style.display === '');
    window.setEditorValue('hello world\n');
    window.confirm = () => true;
    await window.saveEditorFile();
    check('Saving a new file sends create_only first, confirms overwrite on 409 exists, and transitions out of isNew',
      localSaveCalls.length === 2 &&
      localSaveCalls[0].create_only === true &&
      localSaveCalls[1].create_only === undefined &&
      wfState.editor.isNew === false &&
      doc.getElementById('editorReloadBtn').style.display === '');
    window.prompt = () => 'copied_note.txt';
    await window.saveEditorFileAs();
    check('saveEditorFileAs works on local files and resolves relative leaf names in the parent directory',
      localSaveCalls.length === 3 &&
      localSaveCalls[2].path === '/tmp/slowlocal/copied_note.txt' &&
      localSaveCalls[2].create_only === true &&
      wfState.editor.path === '/tmp/slowlocal/copied_note.txt');
    window.closeModal('editorModal');
    const remoteSaveCalls: JsonBody[] = [];
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/remote/save') {
        const b = typeof args.envelope.body === 'string' ? JSON.parse(args.envelope.body) : args.envelope.body;
        remoteSaveCalls.push(b);
        if (b.create_only) return { status: 409, payload: { success: false, exists: true, conflict_etag: '"target-v1"' } };
        return { status: 409, payload: { success: false, error: 'Destination changed.' } };
      }
      return origInvokeEdit(cmd, args);
    };
    await window.openEditor('/tmp/slowremote/keep.txt', 'remote', false);
    window.setEditorValue('unsaved buffer');
    window.prompt = () => '/tmp/slowremote/existing.txt';
    await window.saveEditorFileAs();
    check('remote Save As binds confirmed overwrite to destination version and preserves failed edit',
      remoteSaveCalls.length === 2 && remoteSaveCalls[0].create_only === true &&
      remoteSaveCalls[1].base_etag === '"target-v1"' &&
      window.getEditorValue() === 'unsaved buffer' && wfState.editor.path === '/tmp/slowremote/keep.txt');
    window.closeModal('editorModal');
    window.prompt = origPromptEdit;
    window.confirm = origConfirmEdit;
    window.__TAURI_INTERNALS__.invoke = origInvokeEdit;

    // 15. Paired Bookmarks (`side: 'both'` add, rename with `old_name`, and dual-panel `goBookmark`).
    responses['/api/bookmarks'].bookmarks.both = [
      { name: 'pair-1', local_path: '/tmp/pair-local', remote_path: '/tmp/pair-remote' }
    ];
    await window.openBookmarks('both');
    check('Paired bookmarks render local and remote paths in bookmarksModal',
      doc.getElementById('bookmarkScopeSelect').value === 'both' &&
      doc.getElementById('bookmarkList').textContent.includes('/tmp/pair-local') &&
      doc.getElementById('bookmarkList').textContent.includes('/tmp/pair-remote'));
    const origPromptBm = window.prompt;
    window.prompt = () => 'pair-renamed';
    await window.renameBookmark('both', { name: 'pair-1', local_path: '/tmp/pair-local', remote_path: '/tmp/pair-remote' });
    window.prompt = origPromptBm;
    const bmRenameBody = JSON.parse(calls.filter(c => c.path === '/api/bookmarks/save').pop()!.options.body);
    check('renameBookmark posts old_name, new name, local_path and remote_path',
      bmRenameBody.side === 'both' &&
      bmRenameBody.old_name === 'pair-1' &&
      bmRenameBody.name === 'pair-renamed' &&
      bmRenameBody.local_path === '/tmp/pair-local' &&
      bmRenameBody.remote_path === '/tmp/pair-remote');
    const localBeforePair = calls.filter(c => c.path === '/api/local/list').length;
    const remoteBeforePair = calls.filter(c => c.path === '/api/remote/list').length;
    wfState.tabs = [{ id: 1, name: 'box', connected: true, is_local: false }];
    wfState.activeTab = 1;
    await window.goBookmark('both', { local_path: '/tmp/pair-local', remote_path: '/tmp/pair-remote' });
    check('goBookmark("both") navigates both local and remote panels',
      calls.filter(c => c.path === '/api/local/list').length === localBeforePair + 1 &&
      calls.filter(c => c.path === '/api/remote/list').length === remoteBeforePair + 1);
    wfState.tabs = savedWfTabs;
    wfState.activeTab = savedWfActiveTab;

    // 16. Preferences Modal `resumesupport` (`#prefResumeSupport` + `#prefResumeSize`).
    responses['/api/preferences'].preferences.resumesupport = '4096';
    await window.loadTransferSettings();
    await window.openPreferences();
    check('Preferences modal loads numeric resumesupport into #prefResumeSupport="size" and #prefResumeSize',
      doc.getElementById('prefResumeSupport').value === 'size' &&
      doc.getElementById('prefResumeSize').value === '4096' &&
      doc.getElementById('prefResumeSizeRow').style.display === 'flex');
    doc.getElementById('prefResumeSize').value = '8192';
    await window.savePreferences();
    const prefRsCall = JSON.parse(calls.filter(c => c.path === '/api/preferences' && (c.options.method || 'GET').toUpperCase() === 'POST').pop()!.options.body);
    check('Saving Preferences persists updated resumesupport threshold',
      prefRsCall.preferences.resumesupport === '8192');
    window.closeModal('preferencesModal');

    // 17. Properties Modification Timestamp (`appendMtimeEditor` + `applyPropertiesMtime` on local & remote).
    const prevWfLocalEntries = wfState.local.entries.slice();
    const prevWfFocus = wfState.focusPane;
    wfState.focusPane = 'local';
    wfState.local.entries = [
      { name: 'stamp.txt', is_dir: false, size: 128, mtime: 1700000000, permissions: '-rw-r--r--' },
      { name: 'stamp_dir', is_dir: true, size: 0, mtime: 1700000100, permissions: 'drwxr-xr-x' }
    ];
    wfState.local.selection = new Set(['stamp_dir']);
    responses['/api/local/touch'] = { success: true, changed: 3 };
    await window.openProperties();
    check('Properties modal renders #propertiesMtimeInput, #propertiesMtimeNowBtn and #propertiesMtimeRecursive for directory',
      !!doc.getElementById('propertiesMtimeInput') &&
      !!doc.getElementById('propertiesMtimeNowBtn') &&
      !!doc.getElementById('propertiesMtimeRecursive') &&
      doc.getElementById('propertiesMtimeInput').value.length >= 16);
    doc.getElementById('propertiesMtimeNowBtn').click();
    doc.getElementById('propertiesMtimeRecursive').checked = true;
    const applyMtimeButton = doc.getElementById('propertiesApplyMtimeBtn');
    check('Apply timestamp control uses a listener instead of an onclick property',
      !!applyMtimeButton && applyMtimeButton.onclick === null);
    applyMtimeButton.click();
    await wait(40);
    const localTouchBody = JSON.parse(calls.filter(c => c.path === '/api/local/touch').pop()!.options.body);
    check('applyPropertiesMtime posts mtime and recursive=true to /api/local/touch',
      typeof localTouchBody.mtime === 'number' &&
      localTouchBody.mtime > 1700000000 &&
      localTouchBody.recursive === true &&
      Array.isArray(localTouchBody.names) &&
      localTouchBody.names[0] === 'stamp_dir');
    window.closeModal('propertiesModal');

    // 18. Local File Duplicate (`promptDuplicate('local')` -> `/api/local/copy` & `#paneCtxDuplicateBtn`).
    wfState.local.selection = new Set(['stamp.txt']);
    responses['/api/local/copy'] = { success: true, destination: '/tmp/stamp.txt.copy' };
    const origPromptDup = window.prompt;
    window.prompt = () => 'stamp.txt.bak';
    await window.promptDuplicate('local');
    window.prompt = origPromptDup;
    const localCopyBody = JSON.parse(calls.filter(c => c.path === '/api/local/copy').pop()!.options.body);
    check('promptDuplicate("local") posts source and destination to /api/local/copy',
      localCopyBody.source === 'stamp.txt' &&
      localCopyBody.destination === 'stamp.txt.bak');
    wfState.local.entries = [
      { name: 'stamp.txt', is_dir: false, size: 128, mtime: 1700000000, permissions: '-rw-r--r--' },
      { name: 'stamp_dir', is_dir: true, size: 0, mtime: 1700000100, permissions: 'drwxr-xr-x' }
    ];
    wfState.local.selection = new Set(['stamp.txt']);
    window.openPaneContextMenu('local', { preventDefault() {}, clientX: 20, clientY: 20 });
    check('#paneCtxDuplicateBtn is enabled for a single selected file',
      doc.getElementById('paneCtxDuplicateBtn').disabled === false);
    wfState.local.selection = new Set(['stamp_dir']);
    window.openPaneContextMenu('local', { preventDefault() {}, clientX: 20, clientY: 20 });
    check('#paneCtxDuplicateBtn is disabled when a directory is selected',
      doc.getElementById('paneCtxDuplicateBtn').disabled === true);
    window.closePaneContextMenu();
    wfState.local.entries = prevWfLocalEntries;
    wfState.focusPane = prevWfFocus;

    // 19. Site & Folder Rename (`renameSite` & `renameSiteFolder` -> `/api/sessions/rename`).
    const prevSessions = wfState.sessions.slice();
    wfState.sessions = [
      { name: 'Prod/web1', protocol: 'sftp', host: '10.0.0.5', port: 22, username: 'deploy' }
    ];
    wfState.selectedSite = 'Prod/web1';
    window.renderSites();
    check('renderSites renders folder rename button without breaking .site-folder delete count',
      doc.querySelectorAll('#siteList .site-folder-rename').length === 1 &&
      doc.querySelectorAll('#siteList .site-folder').length === 1);
    responses['/api/sessions/rename'] = { success: true, name: 'Prod/web-primary', renamed: 1 };
    const origPromptRen = window.prompt;
    window.prompt = () => 'Prod/web-primary';
    await window.renameSite();
    const siteRenBody = JSON.parse(calls.filter(c => c.path === '/api/sessions/rename').pop()!.options.body);
    check('renameSite posts old_name and new_name to /api/sessions/rename',
      siteRenBody.old_name === 'Prod/web1' &&
      siteRenBody.new_name === 'Prod/web-primary' &&
      !siteRenBody.folder);
    responses['/api/sessions/rename'] = { success: true, name: 'Staging', renamed: 1 };
    wfState.sessions = [
      { name: 'Prod/web1', protocol: 'sftp', host: '10.0.0.5', port: 22, username: 'deploy' }
    ];
    wfState.selectedSite = 'Prod/web1';
    window.renderSites();
    window.prompt = () => 'Staging';
    const folderRenameButton = doc.querySelector('#siteList .site-folder-rename');
    check('Site Manager folder rename control uses a click listener',
      !!folderRenameButton && folderRenameButton.onclick === null);
    folderRenameButton.click();
    await wait(40);
    window.prompt = origPromptRen;
    const folderRenBody = JSON.parse(calls.filter(c => c.path === '/api/sessions/rename').pop()!.options.body);
    check('renameSiteFolder posts folder=true to /api/sessions/rename',
      folderRenBody.old_name === 'Prod' &&
      folderRenBody.new_name === 'Staging' &&
      folderRenBody.folder === true);
    wfState.sessions = prevSessions;

    // 20. Workspaces Rename (`renameWorkspace`) & `close_existing` (`#workspaceCloseExisting`).
    responses['/api/workspaces'] = {
      success: true,
      workspaces: [{ name: 'ops', tab_count: 2, updated: 1700000500, tabs: [{ name: 'web1', site: 'Prod/web1' }] }]
    };
    responses['/api/workspaces/rename'] = { success: true, workspace: { name: 'ops-renamed', updated: 1700000600 } };
    await window.openWorkspaces();
    check('Workspaces modal keeps 1 row per workspace and renders Rename button + tab summary tooltip',
      doc.getElementById('workspaceList').children.length === 1 &&
      doc.getElementById('workspaceList').textContent.includes('Rename') &&
      doc.querySelector('#workspaceList .site-item span').title.includes('Prod/web1'));
    const origPromptWs = window.prompt;
    window.prompt = () => 'ops-renamed';
    await window.renameWorkspace('ops');
    window.prompt = origPromptWs;
    const wsRenBody = JSON.parse(calls.filter(c => c.path === '/api/workspaces/rename').pop()!.options.body);
    check('renameWorkspace posts old_name and new_name to /api/workspaces/rename',
      wsRenBody.old_name === 'ops' && wsRenBody.new_name === 'ops-renamed');
    doc.getElementById('workspaceCloseExisting').checked = true;
    responses['/api/workspaces/open'] = { success: true, opened: [{ name: 'web1', id: 9 }], failed: [] };
    const origConfirmWs = window.confirm;
    window.confirm = () => true;
    await window.openWorkspace('ops');
    await new Promise(resolve => setTimeout(resolve, 20));
    window.confirm = origConfirmWs;
    doc.getElementById('workspaceCloseExisting').checked = false;
    const wsOpenCloseBody = JSON.parse(calls.filter(c => c.path === '/api/workspaces/open').pop()!.options.body);
    check('openWorkspace forwards close_existing=true when #workspaceCloseExisting is checked',
      wsOpenCloseBody.name === 'ops' && wsOpenCloseBody.close_existing === true);
    window.closeModal('workspacesModal');

    // 21. Synchronize Permissions (`#syncPermissions` + `#syncPermissionsOctal`).
    wfState.tabs = [{ id: 1, name: 'box', connected: true, is_local: false }];
    wfState.activeTab = 1;
    window.openSynchronize();
    doc.getElementById('syncPermissions').value = 'mode';
    window.syncPermissionsChanged();
    doc.getElementById('syncPermissionsOctal').value = '0750';
    check('Selecting Custom octal mode in Synchronize reveals #syncPermissionsOctal',
      doc.getElementById('syncPermissionsOctal').style.display !== 'none');
    const syncPermSettings = window.syncSettings();
    check('syncSettings includes octal permissions when #syncPermissions is "mode"',
      syncPermSettings.permissions === '0750');
    doc.getElementById('syncPermissions').value = '';
    window.syncPermissionsChanged();
    window.closeModal('syncModal');

    // 22. S3 object version restore (`restoreS3Version` + `.s3-version-restore` button).
    wfState.tabs = [{ id: 1, name: 's3-box', connected: true, is_local: false, remote_dir: '/bucket' }];
    wfState.activeTab = 1;
    responses['/api/s3/versions'] = {
      success: true,
      versions: [
        { key: '/bucket/config.json', version_id: 'v-cur', is_latest: true, is_delete_marker: false, size: 100, mtime: 1700000200 },
        { key: '/bucket/config.json', version_id: 'v-old', is_latest: false, is_delete_marker: false, size: 80, mtime: 1700000100 }
      ]
    };
    responses['/api/s3/version-restore'] = { success: true, version_id: 'v-old' };
    doc.getElementById('s3VersionsName').value = 'config.json';
    await window.openS3Versions();
    check('S3 versions modal renders Restore button only for non-latest object versions',
      doc.querySelectorAll('#s3VersionsList .s3-version-restore').length === 1);
    await window.restoreS3Version('config.json', 'v-old');
    const s3RestoreCall = calls.filter(c => c.path === '/api/s3/version-restore').pop();
    check('restoreS3Version posts name and version_id to /api/s3/version-restore',
      !!s3RestoreCall &&
      JSON.parse(s3RestoreCall.options.body).name === 'config.json' &&
      JSON.parse(s3RestoreCall.options.body).version_id === 'v-old');
    window.closeModal('s3VersionsModal');
    delete responses['/api/s3/versions'];
    delete responses['/api/s3/version-restore'];

    // 23. WebDAV dead property removal (`removeDavProperty`) & active lock token query (`loadDavLockToken`).
    wfState.tabs = [{ id: 1, name: 'dav-box', connected: true, is_local: false, remote_dir: '/dav' }];
    wfState.activeTab = 1;
    responses['/api/dav/lock'] = { success: true, path: '/dav/doc.xml', token: 'opaquelocktoken:loaded-77' };
    responses['/api/dav/property'] = { success: true, path: '/dav/doc.xml', property: 'owner_tag', removed: true };
    doc.getElementById('davResourceName').value = 'doc.xml';
    window.openDavTools();
    await window.loadDavLockToken();
    const davLoadLockBody = JSON.parse(calls.filter(c => c.path === '/api/dav/lock').pop()!.options.body);
    check('loadDavLockToken posts action=get and populates #davLockToken',
      davLoadLockBody.action === 'get' &&
      doc.getElementById('davLockToken').value === 'opaquelocktoken:loaded-77');
    doc.getElementById('davLockToken').value = '';
    window.openDavTools();
    check('openDavTools restores cached session lock token synchronously for same resource',
      doc.getElementById('davLockToken').value === 'opaquelocktoken:loaded-77');
    doc.getElementById('davPropName').value = 'owner_tag';
    doc.getElementById('davPropValue').value = 'stale';
    await window.removeDavProperty();
    const davRmPropBody = JSON.parse(calls.filter(c => c.path === '/api/dav/property').pop()!.options.body);
    check('removeDavProperty posts action=remove and clears #davPropValue',
      davRmPropBody.action === 'remove' &&
      davRmPropBody.property === 'owner_tag' &&
      doc.getElementById('davPropValue').value === '');
    window.closeModal('davToolsModal');
    delete responses['/api/dav/lock'];
    delete responses['/api/dav/property'];

    // 24. Interactive Checksum Verification, Algorithm Recalculation, & Manifest Export.
    const savedLocalPath = wfState.local.path;
    const savedLocalEntries = wfState.local.entries;
    wfState.focusPane = 'local';
    wfState.local.path = '/tmp/cs';
    wfState.local.entries = [{ name: 'release.tar.gz', size: 512, is_dir: false, mtime: 1700000000 }];
    wfState.local.selection.clear();
    window.renderPane('local');
    const csRow = Array.from<PageElement>(doc.getElementById('localFileList').children)
      .find(el => el.dataset && el.dataset.name === 'release.tar.gz');
    if (csRow) csRow.click();
    responses['/api/local/checksum'] = {
      success: true,
      algorithm: 'sha-256',
      results: [{ name: 'release.tar.gz', checksum: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }]
    };
    await window.openChecksum('sha-256');
    doc.getElementById('checksumVerifyInput').value = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  release.tar.gz';
    await window.verifyChecksumsInModal();
    check('verifyChecksumsInModal verifies matching sha256sum manifest line',
      doc.getElementById('checksumVerifyStatus').textContent.includes('1/1'));
    doc.getElementById('checksumVerifyInput').value = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    await window.verifyChecksumsInModal();
    check('verifyChecksumsInModal flags digest mismatch',
      doc.getElementById('checksumVerifyStatus').textContent.toLowerCase().includes('mismatch'));
    responses['/api/local/save'] = { success: true };
    const origPromptCsSave = window.prompt;
    window.prompt = () => 'release.tar.gz.sha256';
    await window.saveChecksumManifestFile();
    window.prompt = origPromptCsSave;
    const csSaveCall = calls.filter(c => c.path === '/api/local/save').pop();
    check('saveChecksumManifestFile writes GNU-formatted checksum file via /api/local/save',
      !!csSaveCall &&
      JSON.parse(csSaveCall.options.body).path === '/tmp/cs/release.tar.gz.sha256' &&
      JSON.parse(csSaveCall.options.body).create_only === true &&
      JSON.parse(csSaveCall.options.body).content.includes('  release.tar.gz\n'));
    window.closeModal('propertiesModal');
    wfState.local.path = savedLocalPath;
    wfState.local.entries = savedLocalEntries;
    wfState.local.selection.clear();
    window.renderPane('local');
    delete responses['/api/local/checksum'];
    delete responses['/api/local/save'];

    // 25. Site Manager search filter, Recent sort (`last_used`), & `#siteLastUsedHint`.
    const prevSitesForFilter = wfState.sessions;
    wfState.sessions = [
      { name: 'Alpha/one', protocol: 'sftp', host: 'alpha.example', port: 22, last_used: 1700000100 },
      { name: 'Beta/two', protocol: 'sftp', host: 'beta.example', port: 22, last_used: 1700000900 }
    ];
    doc.getElementById('siteSortSelect').value = 'recent';
    window.renderSites();
    check('Site Manager Recent sort orders most recently connected site first',
      doc.querySelector('#siteList .site-item span').textContent.includes('Beta/two'));
    const siteKey = (key: string, options: KeyboardEventInit = {}) => doc.activeElement.dispatchEvent(
      new window.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...options }));
    const initialSiteRow = doc.querySelector('#siteList .site-item');
    check('Site Manager rows use event listeners for click and keyboard activation',
      initialSiteRow.onclick === null && initialSiteRow.onkeydown === null);
    initialSiteRow.click();
    check('clicking a Site Manager row selects and fills its session',
      wfState.selectedSite === 'Beta/two' && doc.getElementById('siteName').value === 'Beta/two');
    const alphaSiteRow = [...doc.querySelectorAll('#siteList .site-item')]
      .find((row) => row.textContent.includes('Alpha/one'))!;
    alphaSiteRow.focus();
    siteKey('Enter');
    check('Enter activates a focused Site Manager row through its key listener',
      wfState.selectedSite === 'Alpha/one' && doc.getElementById('siteName').value === 'Alpha/one');
    const betaSiteRow = [...doc.querySelectorAll('#siteList .site-item')]
      .find((row) => row.textContent.includes('Beta/two'))!;
    betaSiteRow.focus();
    const siteSpaceKey = new window.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
    betaSiteRow.dispatchEvent(siteSpaceKey);
    check('Space activates a focused Site Manager row and prevents page scrolling',
      wfState.selectedSite === 'Beta/two' && doc.getElementById('siteName').value === 'Beta/two' &&
      siteSpaceKey.defaultPrevented);
    doc.querySelector('#siteList .site-item').focus();
    siteKey('ArrowDown');
    check('Site Manager arrow navigation selects the next displayed session and retains focus',
      wfState.selectedSite === 'Alpha/one' && doc.getElementById('siteName').value === 'Alpha/one' &&
      doc.activeElement.classList.contains('selected'));
    siteKey('w');
    check('Site Manager WASD navigation follows displayed order', wfState.selectedSite === 'Beta/two');
    siteKey('d');
    check('Site Manager D selects the next session', wfState.selectedSite === 'Alpha/one');
    siteKey('s', { ctrlKey: true });
    check('Site Manager leaves modified shortcuts alone', wfState.selectedSite === 'Alpha/one');
    const siteSearchInput = doc.getElementById('siteSearchInput');
    siteSearchInput.value = 'alpha.example';
    siteSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    check('typed input events filter Site Manager by host/name',
      doc.querySelectorAll('#siteList .site-item').length === 1 &&
      doc.querySelector('#siteList .site-item span').textContent.includes('Alpha/one'));
    doc.querySelector('#siteList .site-item').focus();
    siteKey('ArrowDown');
    check('Site Manager navigation stays within filtered sessions',
      wfState.selectedSite === 'Alpha/one' && doc.activeElement.classList.contains('site-item'));
    doc.getElementById('siteSearchInput').focus();
    siteKey('s');
    check('Site Manager navigation does not intercept typing in the filter',
      doc.activeElement === doc.getElementById('siteSearchInput') && wfState.selectedSite === 'Alpha/one');
    window.fillSiteForm(wfState.sessions[1]);
    check('fillSiteForm displays Last connected timestamp when last_used is present',
      doc.getElementById('siteLastUsedHint').style.display !== 'none' &&
      doc.getElementById('siteLastUsedHint').textContent.includes('2023-11-14'));
    siteSearchInput.value = '';
    siteSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    doc.getElementById('siteSortSelect').value = 'name';
    wfState.sessions = prevSitesForFilter;
    window.renderSites();

    // 26. Built-in Editor Find / Replace toolbar button (`openEditorFind`).
    responses['/api/local/edit'] = {
      success: true,
      content: 'line one\nline two\n',
      encoding: 'UTF-8',
      eol: 'lf',
      bom: false,
      info: { size: 18, mtime: 1700000000 }
    };
    await window.openEditor('/tmp/cs/sample.txt', 'local', false);
    window.openEditorFind();
    check('openEditorFind opens CodeMirror search panel inside #editorHost',
      !!doc.querySelector('#editorHost .cm-search'));
    await window.closeEditor();
    delete responses['/api/local/edit'];

    // 27. Session URL format switcher (Session URL / SSHBoss script / OpenSSH command).
    wfState.tabs = [{ id: 1, name: 'sftp-box', connected: true, is_local: false, remote_dir: '/srv/app' }];
    wfState.activeTab = 1;
    responses['/api/session/url'] = {
      success: true,
      url: 'sftp://alice@host.example.test:2222/srv/app',
      open_command: 'open sftp://alice@host.example.test:2222/srv/app',
      script_snippet: 'open "sftp://alice@host.example.test:2222/srv/app" -hostkey="ssh-ed25519 SHA256:Pin1"\ncd "/srv/app"',
      openssh_command: "sftp -P 2222 alice@host.example.test:'/srv/app'",
      include_password: false,
      has_password: false,
      protocol: 'sftp',
      host: 'host.example.test'
    };
    await window.openSessionUrl();
    doc.getElementById('sessionUrlFormat').value = 'script';
    window.updateSessionUrlDisplay();
    check('Session URL format=script displays script_snippet with hostkey and cd',
      doc.getElementById('sessionUrlText').value.includes('-hostkey="ssh-ed25519 SHA256:Pin1"') &&
      doc.getElementById('sessionUrlText').value.includes('\ncd "/srv/app"'));
    doc.getElementById('sessionUrlFormat').value = 'openssh';
    window.updateSessionUrlDisplay();
    check('Session URL format=openssh displays OpenSSH CLI command',
      doc.getElementById('sessionUrlText').value === "sftp -P 2222 alice@host.example.test:'/srv/app'");
    window.closeModal('sessionUrlModal');
    delete responses['/api/session/url'];

    // 28. SSH Host Keys search filter & OpenSSH known_hosts import.
    responses['/api/hostkeys'] = {
      success: true,
      imported: 2,
      skipped: 1,
      entries: [
        { host: 'git.example.test', port: 22, host_port: 'git.example.test@22', key_type: 'ssh-ed25519', fingerprint: 'SHA256:GitFp1', pin: 'ssh-ed25519 SHA256:GitFp1' },
        { host: 'db.example.test', port: 2222, host_port: 'db.example.test@2222', key_type: 'ecdsa-sha2-nistp256', fingerprint: 'SHA256:DbFp2', pin: 'ecdsa-sha2-nistp256 SHA256:DbFp2' }
      ]
    };
    await window.openHostKeysManager();
    await window.importDefaultKnownHosts();
    const khImportCall = calls.filter(c => c.path === '/api/hostkeys' && c.options && c.options.method === 'POST').pop();
    check('importDefaultKnownHosts posts action=import_known_hosts and updates status',
      !!khImportCall &&
      JSON.parse(khImportCall.options.body).action === 'import_known_hosts' &&
      doc.getElementById('hostKeysStatus').textContent.includes('2'));
    const hostKeysSearchInput = doc.getElementById('hostKeysSearchInput');
    hostKeysSearchInput.value = 'db.example.test';
    hostKeysSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    check('typed input events filter cached host keys by query',
      doc.getElementById('hostKeysList').children.length === 1 &&
      doc.getElementById('hostKeysList').textContent.includes('db.example.test:2222'));
    hostKeysSearchInput.value = '';
    hostKeysSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    window.closeModal('hostKeysModal');
    delete responses['/api/hostkeys'];

    // 29. Keep Up to Date dual-local & custom octal permissions.
    wfState.tabs = [{ id: 2, name: 'local-pair', connected: true, is_local: true, remote_dir: '/tmp/right' }];
    wfState.activeTab = 2;
    responses['/api/transfer/keepuptodate'] = { success: true, task_id: 201 };
    window.openKeepUpToDate();
    doc.getElementById('kudPermissions').value = 'mode';
    window.kudPermissionsChanged();
    doc.getElementById('kudPermissionsOctal').value = '0640';
    await window.startKeepUpToDate();
    const kudPermCall = calls.filter(c => c.path === '/api/transfer/keepuptodate').pop();
    check('startKeepUpToDate supports dual-local tabs and forwards custom octal permissions',
      !!kudPermCall &&
      JSON.parse(kudPermCall.options.body).tab === 2 &&
      JSON.parse(kudPermCall.options.body).permissions === '0640');
    window.openKeepUpToDate();
    doc.getElementById('kudPermissions').value = 'default';
    await window.startKeepUpToDate();
    const defaultKudCall = calls.filter(c => c.path === '/api/transfer/keepuptodate').pop();
    const defaultKudBody = defaultKudCall ? JSON.parse(defaultKudCall.options.body) : {};
    check('Keep Up to Date uses service defaults without sending an unsupported permissions token',
      !!defaultKudCall && !Object.hasOwn(defaultKudBody, 'permissions'));
    responses['/api/transfer/keepuptodate'] = {
      success: false,
      error: 'Invalid synchronization permissions (expected off, fromfile, or octal mode such as 0644).',
    };
    window.openKeepUpToDate();
    doc.getElementById('kudPermissions').value = 'mode';
    window.kudPermissionsChanged();
    doc.getElementById('kudPermissionsOctal').value = '0899';
    await window.startKeepUpToDate();
    const invalidKudCall = calls.filter(c => c.path === '/api/transfer/keepuptodate').pop();
    check('Keep Up to Date delegates octal permission validation to the service',
      !!invalidKudCall && JSON.parse(invalidKudCall.options.body).permissions === '0899' &&
        errorLog().includes('Invalid synchronization permissions'));
    window.closeModal('keepUpToDateModal');
    responses['/api/transfer/keepuptodate'] = {
      success: false,
      error: 'Speed limit must be an integer between 0 and 100000000 KiB/s.',
    };
    window.openKeepUpToDate();
    doc.getElementById('kudSpeed').value = '-5';
    await window.startKeepUpToDate();
    const invalidKudSpeedCall = calls.filter(c => c.path === '/api/transfer/keepuptodate').pop();
    check('Keep Up to Date forwards invalid speed for service validation',
      !!invalidKudSpeedCall && JSON.parse(invalidKudSpeedCall.options.body).speed === -5 &&
        errorLog().includes('Speed limit must be an integer between 0 and 100000000 KiB/s.'));
    window.closeModal('keepUpToDateModal');
    delete responses['/api/transfer/keepuptodate'];

    // A single retry can be refused after its eligible snapshot was rendered.
    const refreshCount = () => calls.filter(c => c.path === '/api/transfers').length;
    const beforeRetryRefresh = refreshCount();
    responses['/api/queue/retry'] = { success: false, error: 'staging vanished <img src=x onerror=alert(1)>' };
    await window.retryTask(23);
    const singleRetryCall = calls.filter(c => c.path === '/api/queue/retry').pop()!;
    check('single retry reports an inert server refusal and refreshes its stale snapshot',
      JSON.parse(singleRetryCall.options.body).task_id === 23 &&
      refreshCount() === beforeRetryRefresh + 1 &&
      doc.getElementById('logOutput').textContent.includes('staging vanished <img src=x onerror=alert(1)>') &&
      !doc.getElementById('logOutput').querySelector('img'));
    responses['/api/queue/retry'] = { success: false };
    await window.retryTask(23);
    check('single retry supplies localized fallback when refusal has no detail',
      doc.getElementById('logOutput').textContent.includes('Cannot retry failed transfers.'));
    responses['/api/queue/retry'] = { success: true };
    const beforeSuccessRefresh = refreshCount();
    await window.retryTask(23);
    check('successful single retry still refreshes the queue', refreshCount() === beforeSuccessRefresh + 1);

    // 30. Batch Retry failed transfers (`retryAllFailedTasks`).
    responses['/api/queue/retry'] = { success: true, retried: 3 };
    await window.retryAllFailedTasks();
    const retryAllCall = calls.filter(c => c.path === '/api/queue/retry').pop();
    check('retryAllFailedTasks posts all=true to /api/queue/retry',
      !!retryAllCall &&
      JSON.parse(retryAllCall.options.body).all === true);
    delete responses['/api/queue/retry'];

    // 31. Search result direct Download action via `.search-match-extra-actions`.
    wfState.tabs = [{ id: 1, name: 'sftp-box', connected: true, is_local: false, remote_dir: '/srv/app' }];
    wfState.activeTab = 1;
    responses['/api/remote/search'] = {
      success: true,
      matches: [
        { name: 'deep.log', path: '/srv/app/logs/deep.log', is_dir: false, size: 128 }
      ]
    };
    responses['/api/transfer/download'] = { success: true };
    doc.getElementById('searchTarget').value = 'remote';
    doc.getElementById('searchContents').checked = false;
    window.toggleSearchContents();
    await window.runSearch();
    const dlSearchBtn = doc.querySelector('#searchResults .search-match-extra-actions button');
    check('Search file match renders Download action in .search-match-extra-actions',
      !!dlSearchBtn && dlSearchBtn.textContent === 'Download');
    dlSearchBtn.click();
    await new Promise(resolve => setTimeout(resolve, 60));
    const searchDlCall = calls.filter(c => c.path === '/api/transfer/download').pop();
    check('Clicking Download on a search match queues /api/transfer/download with parent remote_dir',
      !!searchDlCall &&
      JSON.parse(searchDlCall.options.body).remote_dir === '/srv/app/logs' &&
      JSON.parse(searchDlCall.options.body).names[0] === 'deep.log');
    delete responses['/api/remote/search'];
    delete responses['/api/transfer/download'];

    // 32. Search dialog size (`min_size`/`max_size`) & modified date (`modified_after`/`modified_before`) bounds.
    responses['/api/remote/search'] = {
      success: false,
      error: 'Minimum file size cannot exceed maximum file size.',
    };
    window.openSearch('remote');
    doc.getElementById('searchMinSize').value = '4';
    doc.getElementById('searchMinSizeUnit').value = '1024';
    doc.getElementById('searchMaxSize').value = '2';
    doc.getElementById('searchMaxSizeUnit').value = '1024';
    const beforeInvalidSearchCount = calls.filter(c => c.path === '/api/remote/search').length;
    await window.runSearch();
    const invalidSizeSearch = calls.filter(c => c.path === '/api/remote/search').pop();
    const invalidSizeBody = invalidSizeSearch ? JSON.parse(invalidSizeSearch.options.body) : {};
    check('runSearch forwards reversed size bounds to the service',
      calls.filter(c => c.path === '/api/remote/search').length === beforeInvalidSearchCount + 1 &&
        invalidSizeBody.min_size === 4096 && invalidSizeBody.max_size === 2048);
    check('runSearch surfaces the service refusal for reversed size bounds',
      errorLog().includes('Minimum file size cannot exceed maximum file size.'));
    responses['/api/remote/search'] = {
      success: false,
      error: 'Modified-after date cannot be later than modified-before date.',
    };
    doc.getElementById('searchMaxSize').value = '1';
    doc.getElementById('searchMaxSizeUnit').value = '1048576';
    doc.getElementById('searchModifiedAfter').value = '2026-02-10';
    doc.getElementById('searchModifiedBefore').value = '2026-02-01';
    await window.runSearch();
    const invalidDateSearch = calls.filter(c => c.path === '/api/remote/search').pop();
    const invalidDateBody = invalidDateSearch ? JSON.parse(invalidDateSearch.options.body) : {};
    check('runSearch forwards reversed date bounds to the service',
      invalidDateBody.modified_after > invalidDateBody.modified_before);
    check('runSearch surfaces the service refusal for reversed date bounds',
      errorLog().includes('Modified-after date cannot be later than modified-before date.'));
    responses['/api/remote/search'] = { success: true, matches: [] };
    doc.getElementById('searchModifiedBefore').value = '2026-02-10';
    await window.runSearch();
    const boundedSearchCall = calls.filter(c => c.path === '/api/remote/search').pop();
    const boundedSearchBody = boundedSearchCall ? JSON.parse(boundedSearchCall.options.body) : {};
    check('runSearch forwards scaled min_size, max_size, modified_after, and modified_before bounds',
      boundedSearchBody.min_size === 4096 &&
      boundedSearchBody.max_size === 1048576 &&
      typeof boundedSearchBody.modified_after === 'number' &&
      typeof boundedSearchBody.modified_before === 'number' &&
      boundedSearchBody.modified_after < boundedSearchBody.modified_before);
    window.closeModal('searchModal');
    delete responses['/api/remote/search'];

    // 33. Custom Commands interactive `!?prompt?default!` parameters, `!*`, `!.`, and token insertion.
    check('customTemplateNamesFile distinguishes interactive prompts from !* and !. file tokens',
      (await window.customTemplateNamesFile('mkdir !?Folder name?work!')) === false &&
      (await window.customTemplateNamesFile('chmod 600 !*')) === true &&
      (await window.customTemplateNamesFile('call mv ! !.')) === true);
    doc.getElementById('customCmdCommand').value = 'chmod 600';
    window.insertCustomCommandToken('!*');
    check('insertCustomCommandToken appends placeholder with spacing into #customCmdCommand',
      doc.getElementById('customCmdCommand').value === 'chmod 600 !*');
    await window.openCustomCommands();
    doc.getElementById('customCmdName').value = 'Prompt Mkdir';
    doc.getElementById('customCmdCommand').value = 'mkdir !?Folder label?default-dir!';
    doc.getElementById('customCmdScope').value = 'remote';
    await window.saveCustomCommand();
    window.focusPane('remote');
    const origPromptCc = window.prompt;
    const origConfirmCc = window.confirm;
    let seenPromptArgs = null;
    window.prompt = (label, defVal) => {
      seenPromptArgs = [label, defVal];
      return 'release-2026';
    };
    window.confirm = () => true;
    await window.runCustomCommand();
    window.prompt = origPromptCc;
    window.confirm = origConfirmCc;
    const ccPromptRun = calls.filter(c => c.path === '/api/custom-commands' && JSON.parse(c.options.body || '{}').action === 'run').pop();
    const ccPromptBody = ccPromptRun ? JSON.parse(ccPromptRun.options.body) : {};
    check('runCustomCommand prompts for !?label?default! and posts prompt_values without requiring file selection',
      !!seenPromptArgs &&
      seenPromptArgs[0] === 'Folder label' &&
      seenPromptArgs[1] === 'default-dir' &&
      Array.isArray(ccPromptBody.prompt_values) &&
      ccPromptBody.prompt_values[0] === 'release-2026' &&
      Array.isArray(ccPromptBody.filenames) &&
      ccPromptBody.filenames.length === 0);
    window.closeModal('customCommandsModal');
    delete responses['/api/custom-commands'];

    // 34. Bookmarks filter (`#bookmarkSearchInput`) and reordering (`POST /api/bookmarks/reorder`).
    responses['/api/bookmarks'].bookmarks.local = [
      { name: 'alpha', path: '/srv/alpha' },
      { name: 'beta', path: '/srv/beta' }
    ];
    responses['/api/bookmarks/reorder'] = {
      success: true,
      bookmarks: [
        { name: 'beta', path: '/srv/beta' },
        { name: 'alpha', path: '/srv/alpha' }
      ]
    };
    await window.openBookmarks('local');
    const bookmarkSearchInput = doc.getElementById('bookmarkSearchInput');
    bookmarkSearchInput.value = 'beta';
    bookmarkSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    check('typed input events filter visible bookmarks without mutating total count',
      doc.getElementById('bookmarkList').children.length === 1 &&
      doc.getElementById('bookmarkList').textContent.includes('beta'));
    bookmarkSearchInput.value = '';
    bookmarkSearchInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    await window.reorderBookmark('local', 'beta', 'up');
    const bmReorderCall = calls.filter(c => c.path === '/api/bookmarks/reorder').pop();
    check('reorderBookmark posts side, name, and direction to /api/bookmarks/reorder and updates order',
      !!bmReorderCall &&
      JSON.parse(bmReorderCall.options.body).name === 'beta' &&
      JSON.parse(bmReorderCall.options.body).direction === 'up' &&
      doc.getElementById('bookmarkList').children[0].textContent.includes('beta'));
    window.closeModal('bookmarksModal');
    delete responses['/api/bookmarks/reorder'];

    // 35. Configurable Compare Directories modes (`#compareDirsModal`).
    wfState.local.entries = [
      { name: 'newer_same_size.txt', size: 100, mtime: 500, is_dir: false, permissions: '-rw-r--r--' },
      { name: 'older_diff_size.txt', size: 250, mtime: 100, is_dir: false, permissions: '-rw-r--r--' },
      { name: 'only_local_dir', size: 0, mtime: 300, is_dir: true, permissions: 'drwxr-xr-x' }
    ];
    wfState.remote.entries = [
      { name: 'newer_same_size.txt', size: 100, mtime: 200, is_dir: false, permissions: '-rw-r--r--' },
      { name: 'older_diff_size.txt', size: 100, mtime: 400, is_dir: false, permissions: '-rw-r--r--' }
    ];
    window.openCompareDirectoriesModal();
    doc.getElementById('compareCriteriaSelect').value = 'size';
    doc.getElementById('compareIncludeDirs').checked = false;
    await window.applyCompareDirectoriesModal();
    check('Compare directories size-only mode with includeDirs=false selects size differences and skips missing folders',
      wfState.local.selection.has('older_diff_size.txt') &&
      !wfState.local.selection.has('newer_same_size.txt') &&
      !wfState.local.selection.has('only_local_dir'));
    await window.compareDirectories('time_or_size', true);
    wfState.compareCriteria = 'time_or_size';
    wfState.compareIncludeDirs = true;

    // 36. High-density Commander shell: central transfer spine, protocol-contextual
    // remote header pills, explorer-mode toolbar toggle, and collapsible/tall bottom dock.
    const mainChildren = Array.from(doc.querySelector('.commander-main').children).map(el => el.id || el.className);
    check('commander-main arranges localPane, central commander-actions spine, and remotePane in order',
      mainChildren[0] === 'localPane' &&
      mainChildren[1].includes('commander-actions') &&
      mainChildren[2] === 'remotePane');
    check('menu-bar-right hosts statusBadge, themeToggleBtn, and languageSelect without duplicate toolbar brand',
      !!doc.querySelector('.menu-bar-right #statusBadge') &&
      !!doc.querySelector('.menu-bar-right #themeToggleBtn') &&
      !!doc.querySelector('.menu-bar-right #languageSelect') &&
      doc.querySelectorAll('.app-toolbar .toolbar-cluster').length === 4);

    window.toggleExplorerMode();
    check('explorerModeBtn reflects active single-panel state and clears when exiting explorer mode',
      doc.getElementById('explorerModeBtn').classList.contains('active') &&
      doc.querySelector('.commander-main').classList.contains('explorer-mode'));
    window.toggleExplorerMode();
    check('exiting explorerModeBtn clears active class',
      !doc.getElementById('explorerModeBtn').classList.contains('active'));

    wfState.tabs = [{ id: 1, protocol: 's3', session: { protocol: 's3' }, connected: true, label: 's3://bucket', remote_dir: '/' }];
    wfState.activeTab = 1;
    window.updateRemoteDesktopButton();
    check('remote header exposes S3 versions shortcut only on S3 tabs and WebDAV shortcut only on WebDAV tabs',
      !doc.getElementById('remoteS3Btn').hidden &&
      doc.getElementById('remoteDavBtn').hidden);
    wfState.tabs = [{ id: 1, protocol: 'webdav', session: { protocol: 'webdav' }, connected: true, label: 'davs://cloud', remote_dir: '/' }];
    window.updateRemoteDesktopButton();
    check('remote header switches to DAV shortcut on WebDAV tabs',
      !doc.getElementById('remoteDavBtn').hidden &&
      doc.getElementById('remoteS3Btn').hidden);

    const lowerPanelEl = doc.getElementById('lowerPanel');
    window.switchTab('queue');
    await new Promise(resolve => setTimeout(resolve, 25));
    check('Transfer Queue tab shows queueControlsGroup and hides log/cli dock controls',
      !doc.getElementById('queueControlsGroup').hidden &&
      doc.getElementById('logControlsGroup').hidden &&
      doc.getElementById('cliControlsGroup').hidden);
    window.toggleLowerPanel();
    check('toggleLowerPanel collapses lowerPanel and updates aria-expanded',
      lowerPanelEl.classList.contains('collapsed') &&
      doc.getElementById('toggleLowerPanelBtn').getAttribute('aria-expanded') === 'false');
    window.switchTab('log');
    await new Promise(resolve => setTimeout(resolve, 25));
    check('selecting Log tab un-collapses lowerPanel and switches contextual controls to logControlsGroup',
      !lowerPanelEl.classList.contains('collapsed') &&
      doc.getElementById('queueControlsGroup').hidden &&
      !doc.getElementById('logControlsGroup').hidden &&
      doc.getElementById('cliControlsGroup').hidden);
    window.switchTab('cli');
    check('selecting CLI Console tab switches contextual controls to cliControlsGroup',
      !doc.getElementById('cliControlsGroup').hidden &&
      doc.getElementById('logControlsGroup').hidden);
    window.toggleLowerPanelTall();
    check('toggleLowerPanelTall expands lowerPanel height and marks expandLowerPanelBtn active',
      lowerPanelEl.classList.contains('tall') &&
      doc.getElementById('expandLowerPanelBtn').classList.contains('active'));
    window.toggleLowerPanelTall();
    window.switchTab('queue');
    await new Promise(resolve => setTimeout(resolve, 25));

    wfState.tabs = savedWfTabs;
    wfState.activeTab = savedWfActiveTab;
    window.updateRemoteDesktopButton();

    // 37. Unified workspace-bar, logical pane-header order, cross-pane spine,
    // categorized menu dropdowns, and 3-tab Site Manager sub-tabs.
    check('workspace-bar combines session tabs-bar and app-toolbar on a single unified strip',
      !!doc.querySelector('.workspace-bar > .tabs-bar') &&
      !!doc.querySelector('.workspace-bar > .app-toolbar') &&
      doc.querySelectorAll('.menu-bar .menu-item').length === 8 &&
      doc.querySelectorAll('.menu-dropdown .menu-section-title').length >= 15);
    const localHeaderGroups = Array.from(doc.querySelector('#localPane .pane-header').children).map(el => el.className);
    check('pane-header orders pane-title, pane-nav-group, path-input-group, and pane-create-group left to right',
      localHeaderGroups[0] === 'pane-title' &&
      localHeaderGroups[1] === 'pane-nav-group' &&
      localHeaderGroups[2] === 'path-input-group' &&
      localHeaderGroups[3] === 'pane-create-group');
    const spineLabels = Array.from(doc.querySelectorAll('.commander-actions .action-label')).map(el => el.textContent.trim());
    const expectedActions = ['Copy', 'Move', 'Delete', 'Edit', 'Compare', 'Synchronize', 'Select all', 'Deselect'];
    check('file actions offer the eight requested operations without duplicate upload and download',
      JSON.stringify(spineLabels) === JSON.stringify(expectedActions));
    check('narrow-screen file actions match the spine without a floating selection bar',
      JSON.stringify(Array.from(doc.querySelectorAll('.mobile-file-actions .action-label')).map(el => el.textContent.trim())) === JSON.stringify(expectedActions) &&
      !doc.querySelector('.floating-action-bar'));
    const originalFocus = wfState.focusPane;
    window.focusPane('local');
    doc.querySelector('.mobile-file-actions [data-click-action="shell-select-all"]').click();
    check('narrow-screen select all acts on the focused local pane', wfState.local.selection.size === wfState.local.entries.length);
    doc.querySelector('.mobile-file-actions [data-click-action="shell-clear-selection"]').click();
    check('narrow-screen deselect clears the focused pane', wfState.local.selection.size === 0);
    window.focusPane('remote');
    doc.querySelector('.mobile-file-actions [data-click-action="shell-select-all"]').click();
    check('narrow-screen select all acts on the focused remote pane', wfState.remote.selection.size === wfState.remote.entries.length);
    doc.querySelector('.mobile-file-actions [data-click-action="shell-clear-selection"]').click();
    check('narrow-screen deselect clears the remote pane', wfState.remote.selection.size === 0);
    window.focusPane(originalFocus);

    doc.getElementById('siteTabNetworkBtn').click();
    check('switchSiteFormTab("network") activates Tunnel & Proxy pane and hides Connection pane',
      doc.getElementById('siteTabNetwork').classList.contains('active') &&
      !doc.getElementById('siteTabGeneral').classList.contains('active') &&
      doc.getElementById('siteTabNetworkBtn').getAttribute('aria-selected') === 'true');
    doc.getElementById('siteProtocol').value = 'local';
    window.siteProtocolChanged();
    check('switching Site Manager protocol to local while on network tab returns to general tab',
      doc.getElementById('siteTabGeneral').classList.contains('active') &&
      !doc.getElementById('siteTabProtocolBtn').classList.contains('has-proto-opts'));
    doc.getElementById('siteProtocol').value = 's3';
    window.siteProtocolChanged();
    check('selecting S3 protocol marks Protocol & Options sub-tab with has-proto-opts indicator',
      doc.getElementById('siteTabProtocolBtn').classList.contains('has-proto-opts'));
    doc.getElementById('siteProtocol').value = 'sftp';
    window.siteProtocolChanged();
    window.switchSiteFormTab('general');

    // 38. Disconnected Remote Quick-Connect Hub, empty-filter clear action,
    // toolbar hidden-files toggle, dock click-to-collapse, and 3-tab Preferences.
    const prevTabs38 = wfState.tabs;
    const prevActive38 = wfState.activeTab;
    const prevSessions38 = wfState.sessions;
    wfState.sessions = [
      { name: 'Prod/api', protocol: 'sftp', host: 'api.example.internal', port: 22, username: 'deploy', color: '#3b82f6', last_used: 200 },
      { name: 'Backups/s3', protocol: 's3', host: 's3.amazonaws.com', port: 443, username: 'AKIA', last_used: 100 }
    ];
    wfState.tabs = [];
    wfState.activeTab = null;
    window.renderTabs();
    window.updateRemoteDesktopButton();
    window.renderPane('remote');
    check('disconnected remote pane shows Quick-Connect Hub, saved sites grid, and empty-tab hint instead of blank void',
      !doc.getElementById('remoteEmptyHub').hidden &&
      doc.getElementById('remoteFileTable').hidden &&
      !doc.getElementById('emptyTabHint').hidden &&
      doc.querySelectorAll('#quickConnectSites .quick-site-card').length === 2);
    doc.getElementById('quickProtocol').value = 's3';
    window.quickProtocolChanged();
    check('quickProtocolChanged updates quickPort default from 22 to 443 for S3',
      doc.getElementById('quickPort').value === '443');
    doc.getElementById('quickProtocol').value = 'sftp';
    window.quickProtocolChanged();

    wfState.tabs = prevTabs38;
    wfState.activeTab = prevActive38;
    wfState.sessions = prevSessions38;
    window.renderTabs();
    window.updateRemoteDesktopButton();
    window.renderPane('remote');
    check('reconnected remote pane hides Quick-Connect Hub and shows uppercase protocol badge',
      doc.getElementById('remoteEmptyHub').hidden &&
      !doc.getElementById('remoteFileTable').hidden &&
      doc.getElementById('emptyTabHint').hidden &&
      !doc.getElementById('remoteProtoBadge').hidden);

    const previousPaneFilter = responses['/api/pane/filter'];
    responses['/api/pane/filter'] = { success: true, matches: LOCAL_ENTRIES.map(() => false) };
    doc.getElementById('localFilterInput').value = '__no_such_item_xyz__';
    await window.setPaneFilter('local', '__no_such_item_xyz__');
    check('unmatched pane filter reveals empty-state message and Clear filter button',
      !doc.getElementById('localEmptyState').hidden &&
      !doc.getElementById('localClearFilterBtn').hidden);
    window.clearPaneFilter('local');
    if (previousPaneFilter === undefined) delete responses['/api/pane/filter'];
    else responses['/api/pane/filter'] = previousPaneFilter;
    check('clearPaneFilter resets filter input and hides empty-state notice',
      doc.getElementById('localFilterInput').value === '' &&
      doc.getElementById('localEmptyState').hidden);

    const wasShowingHidden = Boolean(wfState.showHidden);
    window.toggleHiddenFiles();
    check('hiddenFilesToolbarBtn syncs active state and aria-pressed with toggleHiddenFiles',
      doc.getElementById('hiddenFilesToolbarBtn').classList.contains('active') === !wasShowingHidden &&
      doc.getElementById('hiddenFilesToolbarBtn').getAttribute('aria-pressed') === String(!wasShowingHidden));
    window.toggleHiddenFiles();

    window.switchTab('queue');
    window.dockTabClick('queue');
    check('clicking already-active dock tab collapses lowerPanel',
      doc.getElementById('lowerPanel').classList.contains('collapsed'));
    window.dockTabClick('queue');
    await new Promise(resolve => setTimeout(resolve, 25));
    check('clicking collapsed dock tab re-expands lowerPanel',
      !doc.getElementById('lowerPanel').classList.contains('collapsed'));

    doc.getElementById('prefTabSafetyBtn').click();
    check('Preferences 3-tab navigation switches cleanly between Transfers, Safety, and Scripts',
      doc.getElementById('prefTabSafety').classList.contains('active') &&
      !doc.getElementById('prefTabTransfers').classList.contains('active') &&
      doc.getElementById('prefTabSafetyBtn').getAttribute('aria-selected') === 'true');
    doc.getElementById('prefTabScriptsBtn').click();
    check('Preferences Scripts sub-tab activates installer scripts section',
      doc.getElementById('prefTabScripts').classList.contains('active') &&
      !!doc.querySelector('#fullBackupModal .dialog-grid-2') &&
      !!doc.querySelector('#davToolsModal .dialog-grid-2'));
    doc.getElementById('prefTabTransfersBtn').click();

    // CLI Console focus & shortcut isolation + Help menu Terminal Help entry.
    {
      const savedPromptCli = window.prompt;
      const cliMaskPrompts: unknown[] = [];
      window.prompt = question => { cliMaskPrompts.push(question); return null; };
      doc.getElementById('tabCliBtn').focus();
      window.dockTabClick('cli');
      check('clicking CLI Console tab focuses #cliInput immediately',
        doc.activeElement === doc.getElementById('cliInput'));
      doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', { key: '-', bubbles: true, cancelable: true }));
      doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', { key: '+', bubbles: true, cancelable: true }));
      doc.getElementById('cliOutput').dispatchEvent(new window.MouseEvent('click', { bubbles: true }));
      check('clicking #cliOutput with no selection keeps #cliInput focused',
        doc.activeElement === doc.getElementById('cliInput'));
      doc.getElementById('tabCli').dispatchEvent(new window.KeyboardEvent('keydown', { key: '-', bubbles: true, cancelable: true }));
      doc.getElementById('tabCli').dispatchEvent(new window.KeyboardEvent('keydown', { key: '+', bubbles: true, cancelable: true }));
      window.clearCliConsole();
      check('clearCliConsole returns focus to #cliInput and typing - or + in CLI Console never opens Commander mask popup',
        doc.activeElement === doc.getElementById('cliInput') && cliMaskPrompts.length === 0,
        JSON.stringify(cliMaskPrompts));
      window.switchTab('queue');
      await new Promise(resolve => setTimeout(resolve, 25));
      check('switching away from CLI Console blurs #cliInput so file-pane shortcuts work normally',
        doc.activeElement !== doc.getElementById('cliInput'));

      check('Help menu and SSHBoss Help modal both expose Terminal Help',
        !!doc.querySelector('#helpMenu button[data-menu-action="open-terminal-help"]') &&
        !!doc.querySelector('#helpModal button[data-click-action="dialog-help-terminal-copy"]'));
      window.showTerminalCopyHelp();
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: '-', bubbles: true, cancelable: true }));
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: '+', bubbles: true, cancelable: true }));
      check('Commander - and + mask shortcuts do not fire while #terminalHelpModal is open',
        doc.getElementById('terminalHelpModal').classList.contains('open') && cliMaskPrompts.length === 0);
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      check('Escape closes #terminalHelpModal opened from Commander Help',
        !doc.getElementById('terminalHelpModal').classList.contains('open'));
      window.prompt = savedPromptCli;
    }

    // Untouched GUI defaults must not override automatically matched presets.
    {
      const defaults = window.preferencesToSettings({transfer: 'binary', speed: 0, preserve_time: true, newer_only: false, no_permissions: false});
      window.eval('transferSettings = ' + JSON.stringify(defaults));
      let opts = window.transferOptions();
      check('automatic preset inherits untouched GUI defaults',
        !('transfer' in opts) && !('speed' in opts) && !('preserve_time' in opts) &&
        !('newer_only' in opts) && !('no_permissions' in opts));
      const explicit = window.preferencesToSettings({transfer: 'binary', speed: 0, preserve_time: true, newer_only: false, no_permissions: false,
        preset_overrides: ['transfer', 'speed', 'preserve_time', 'newer_only', 'no_permissions']});
      window.eval('transferSettings = ' + JSON.stringify(explicit));
      opts = window.transferOptions();
      check('explicit default-valued overrides are sent and survive preferences',
        opts.transfer === 'binary' && opts.speed === 0 && opts.preserve_time === true &&
        opts.newer_only === false && opts.no_permissions === false &&
        window.settingsToPreferences(explicit).preset_overrides.length === 5);
      window.eval('transferSettings = ' + JSON.stringify(defaults));
      window.openTransferSettings();
      const preserve = doc.getElementById('transferPreserveTime');
      preserve.checked = false;
      preserve.dispatchEvent(new window.Event('change', {bubbles: true}));
      preserve.checked = true;
      preserve.dispatchEvent(new window.Event('change', {bubbles: true}));
      await window.saveTransferSettings();
      check('an explicitly toggled default-valued override is persisted',
        window.transferOptions().preserve_time === true &&
        JSON.parse(calls.filter(c => c.path === '/api/preferences').pop()!.options.body).preferences.preset_overrides.includes('preserve_time'));
      window.eval('transferSettings = ' + JSON.stringify(explicit));
      window.openTransferSettings();
      const mode = doc.getElementById('transferMode');
      mode.value = '';
      mode.dispatchEvent(new window.Event('change', {bubbles: true}));
      await window.saveTransferSettings();
      check('choosing default mode clears the explicit transfer override', !('transfer' in window.transferOptions()));
      check('preferences support automatic-by-mask transfer mode',
        Array.from(doc.getElementById('prefTransfer').options).some(option => option.value === 'automatic'));
      window.openTransferSettings();
      doc.getElementById('transferSpeed').value = '100000001';
      await window.saveTransferSettings();
      const speedSave = calls.filter(c => c.path === '/api/preferences').pop();
      check('transfer speed policy is delegated to the service',
        !!speedSave && JSON.parse(speedSave.options.body).preferences.speed === 100000001,
        speedSave && speedSave.options.body);
      doc.getElementById('transferSpeed').value = '0';
      await window.saveTransferSettings();
      window.openTransferSettings();
      doc.getElementById('transferResumeSupport').value = 'size';
      doc.getElementById('transferResumeSize').value = '-4096';
      await window.saveTransferSettings();
      const resumeSave = calls.filter(c => c.path === '/api/preferences').pop();
      check('resume-size policy is delegated to the service',
        !!resumeSave && JSON.parse(resumeSave.options.body).preferences.resumesupport === '-4096',
        resumeSave && resumeSave.options.body);
      window.openTransferSettings();
      doc.getElementById('transferPresetPermissions').value = 'mode';
      doc.getElementById('transferPresetModeOctal').value = '0899';
      await window.saveTransferSettings();
      const permissionSave = calls.filter(c => c.path === '/api/preferences').pop();
      check('transfer permission-mode policy is delegated to the service',
        !!permissionSave && JSON.parse(permissionSave.options.body).preferences.permissions === '0899',
        permissionSave && permissionSave.options.body);
    }

    // Completed features: string matched preset & rule persistence, CLI lcd local sync & canonical completion,
    // Preferences resume default, and Editor Go-to-line + Search match line jump.
    {
      // 1. Transfer Presets: string `matched` from Rust `/api/presets`, `filename=` query param,
      //    reopening `#transferModal` preserves rule/permission/EOL/preserve_time='all' fields,
      //    and `saveTransferSettings()` forwards octal `permissions` + `preserve_time_dirs` in `transferOptions()`.
      wfState.focusPane = 'local';
      wfState.local.selection.clear();
      wfState.local.selection.add('a.txt');
      responses['/api/presets'] = {
        success: true,
        matched: 'StringMatchedPreset',
        presets: [{
          name: 'StringMatchedPreset',
          description: 'transfer=ascii preservetime=all permissions=0644',
          transfer: 'ascii',
          preserve_time: 'all',
          newer_only: true,
          speed: 384,
          permissions: '0644',
          eol: 'lf',
          mask: '*.txt',
          host: '127.0.0.1',
          username: 'user',
          remote_dir: '/tmp/*',
          local_dir: '/tmp/*'
        }]
      };
      window.openTransferSettings();
      await window.loadTransferPresets();
      const lastPresetsGet = calls.filter(c => c.path === '/api/presets' && (!c.options.method || c.options.method === 'GET')).pop();
      check('loadTransferPresets passes selected filename and renders string matched preset from backend',
        !!lastPresetsGet &&
        String(lastPresetsGet.url || '').indexOf('filename=a.txt') >= 0 &&
        doc.getElementById('transferPresetMatchedHint').style.display === 'flex' &&
        doc.getElementById('transferPresetMatchedHint').textContent.indexOf('StringMatchedPreset') >= 0);

      window.applyMatchedTransferPreset();
      await window.saveTransferSettings();
      const savedPresetOpts = window.transferOptions();
      check('saving a selected preset forwards octal permissions and preserve_time_dirs in transferOptions()',
        savedPresetOpts.preset === 'StringMatchedPreset' &&
        savedPresetOpts.permissions === '0644' &&
        savedPresetOpts.preserve_time !== false &&
        savedPresetOpts.preserve_time_dirs === true);

      // The transfer settings are kept in the preferences document, so the
      // permission mode and the directory timestamps survive a restart.
      const prefsSave = calls.filter(c => c.path === '/api/preferences'
        && String(c.options.method || 'POST').toUpperCase() === 'POST').pop();
      const prefsBody = prefsSave ? JSON.parse(prefsSave.options.body) : {};
      const prefRoundTrip = window.preferencesToSettings({
        permissions: '0644', preserve_time_dirs: true
      });
      check('the transfer dialog keeps its permission mode and directory timestamps in the preferences',
        !!prefsBody.preferences &&
        prefsBody.preferences.permissions === '0644' &&
        prefsBody.preferences.preserve_time_dirs === true &&
        prefRoundTrip.permissions === '0644' &&
        prefRoundTrip.preserveTimeDirs === true);
      doc.getElementById('transferCaptureUpload').checked = true;
      await window.saveTransferSettings();
      const capturePrefsSave = calls.filter(c => c.path === '/api/preferences'
        && String(c.options.method || 'POST').toUpperCase() === 'POST').pop();
      const captureRoundTrip = window.preferencesToSettings({ capture_upload: true });
      check('captured-upload retention is forwarded, stored, and read back from the preferences',
        window.transferOptions().capture_upload === true &&
        !!capturePrefsSave &&
        JSON.parse(capturePrefsSave.options.body).preferences.capture_upload === true &&
        captureRoundTrip.captureUpload === true);

      window.openTransferSettings();
      await new Promise(resolve => setTimeout(resolve, 25));
      check('reopening #transferModal restores preset permissions, octal mode, EOL, and rule fields',
        doc.getElementById('transferPresetPermissions').value === 'mode' &&
        doc.getElementById('transferPresetModeOctal').value === '0644' &&
        doc.getElementById('transferPresetEol').value === 'lf' &&
        doc.getElementById('transferPresetHost').value === '127.0.0.1');
      await window.resetTransferSettings();
      window.closeModal('transferModal');
      delete responses['/api/presets'];

      // 2. Preferences `#prefResume` defaults to false when `resume` is omitted/false.
      window.fillPreferencesForm({});
      check('fillPreferencesForm defaults #prefResume to unchecked when resume is omitted',
        doc.getElementById('prefResume').checked === false &&
        doc.getElementById('prefPreserveTime').checked === true);
      await window.loadTransferSettings();

      // 3. CLI Console: expanded canonical Tab-completion (`lmkdir`, `find`, `savepreset`, `backup`)
      //    and `lcd` updating `state.local.path` from `result.local_dir` on local/disconnected tabs.
      const cliIn = doc.getElementById('cliInput');
      const pressCliKey = (key: string) => cliIn.dispatchEvent(new window.KeyboardEvent('keydown', {
        key, bubbles: true, cancelable: true
      }));
      cliIn.value = 'lmk';
      pressCliKey('Tab');
      const completedLmkdir = cliIn.value;
      cliIn.value = 'savep';
      pressCliKey('Tab');
      const completedSavepreset = cliIn.value;
      const prevLocalPath = wfState.local.path;
      const prevExecResp = responses['/api/command/exec'];
      const prevLocalListResp = responses['/api/local/list'];
      responses['/api/command/exec'] = {
        success: true,
        exit_code: 0,
        stdout: '/tmp/cli-moved\n',
        stderr: '',
        local_dir: '/tmp/cli-moved'
      };
      responses['/api/local/list'] = { success: true, path: '/tmp/cli-moved', entries: [] };
      cliIn.value = 'lcd /tmp/cli-moved';
      await window.execCliCommand();
      const lastCliExec = calls.filter(c => c.path === '/api/command/exec').pop();
      const lastLocalList = calls.filter(c => c.path === '/api/local/list').pop();
      check('CLI Console completes lmkdir/savepreset, sends local_dir, and updates local pane from result.local_dir',
        completedLmkdir === 'lmkdir ' &&
        completedSavepreset === 'savepreset ' &&
        !!lastCliExec && JSON.parse(lastCliExec.options.body).local_dir === prevLocalPath &&
        wfState.local.path === '/tmp/cli-moved' &&
        !!lastLocalList && decodeURIComponent(String(lastLocalList.url || '')).indexOf('/tmp/cli-moved') >= 0);
      responses['/api/command/exec'] = prevExecResp;
      responses['/api/local/list'] = prevLocalListResp;
      await window.loadLocal(prevLocalPath);

      // 4. Editor Go-to-line button, live cursor indicator, and Search content-match line jump.
      check('Editor toolbar exposes #editorGotoLineBtn and #editorCursorPos',
        !!doc.getElementById('editorGotoLineBtn') && !!doc.getElementById('editorCursorPos'));
      const prevRemoteEdit = responses['/api/remote/edit'];
      const prevRemoteSearch = responses['/api/remote/search'];
      responses['/api/remote/edit'] = {
        success: true,
        content: 'line1\nline2\nline3\nneedle line 4\nline5\n',
        info: { size: 38, mtime: 1700000000, mtime_ns: '1700000000000000000', encoding: 'UTF-8', eol: 'lf', bom: false }
      };
      responses['/api/remote/search'] = {
        success: true,
        scanned: 1,
        skipped: 0,
        bytes_scanned: 38,
        matches: [{
          name: 'keep.txt',
          path: '/tmp/slowremote/keep.txt',
          size: 38,
          is_dir: false,
          line: 4,
          snippet: 'needle line 4'
        }]
      };
      window.openSearch('remote');
      doc.getElementById('searchContents').checked = true;
      window.toggleSearchContents();
      doc.getElementById('searchText').value = 'needle';
      await window.runSearch();
      const matchEditBtn = Array.from(doc.querySelectorAll('#searchResults button'))
        .find(b => b.textContent === 'Edit')!;
      check('Search content match renders Edit action button', !!matchEditBtn);
      matchEditBtn.click();
      await new Promise(resolve => setTimeout(resolve, 70));
      if (window.SSHBossEditor) {
        check('Search Edit action opens #editorModal jumped directly to match.line and updates #editorCursorPos',
          doc.getElementById('editorModal').classList.contains('open') &&
          doc.getElementById('editorCursorPos').textContent.indexOf('4') >= 0);
        window.openEditorGotoLine();
        check('openEditorGotoLine() opens CodeMirror .cm-goto-line panel inside #editorHost',
          !!doc.querySelector('#editorHost .cm-goto-line'));
      }
      window.closeEditor();
      responses['/api/remote/edit'] = prevRemoteEdit;
      if (prevRemoteSearch) responses['/api/remote/search'] = prevRemoteSearch;
      else delete responses['/api/remote/search'];
    }
  }

  /* -------------------------------------------------------------- *
   * Installing a vault SSH key on the connected server               *
   * -------------------------------------------------------------- */
  {
    const KEY = 'vaultkey://0123456789abcdef0123456789abcdef';
    const LABEL = 'work-laptop-key';
    const installButton = doc.getElementById('installVaultKeyBtn');
    /* A success toast is the #toast box; only an error goes to the log panel,
     * so the two are read from the two places they are actually written. */
    const toastText = () => doc.getElementById('toast').textContent;
    const savedStatus = responses['/api/status'];
    const savedPrompt = window.prompt;
    const savedCopyId = responses['/api/session/copyid'];
    const savedUseKey = responses['/api/vault/keys/use'];
    const savedSave = responses['/api/sessions/save'];
    const baseTab = { id: 1, name: 'local test', connected: true,
      session: { protocol: 'sftp', host: '127.0.0.1', port: 2222, username: 'user', hostkey: '*' },
      remote_dir: '/tmp/slowremote', local_dir: '/tmp/slowlocal', error: '' };
    const statusWith = (tab: JsonBody | null) => ({ tabs: tab ? [tab] : [], active_tab: tab ? tab.id : null,
      paused: false, local_dir: '/tmp/slowlocal', remote_dir: '/tmp/slowremote' });
    const count = (path: string) => calls.filter(call => call.path === path).length;
    const body = (call: StubCall) => JSON.parse(call.options.body);
    /* One picker, two jobs: choosing a key for a form field and choosing a key
     * to install. The field the picker usually fills is watched, so installing
     * cannot quietly write a reference into the session dialog as well. */
    const siteKeyBefore = doc.getElementById('siteKey').value;
    const openPickerAndChoose = async () => {
      await window.openInstallVaultKey();
      await new Promise(resolve => setTimeout(resolve, 20));
      const choice = doc.querySelector('#sshKeyVaultList button');
      if (choice) choice.click();
      await new Promise(resolve => setTimeout(resolve, 40));
      return !!choice;
    };

    check('the install-key button is a toolbar button the markup starts hidden',
      !!installButton && installButton.classList.contains('toolbar-button') &&
        /id="installVaultKeyBtn"\s+hidden/.test(html), String(!!installButton));

    responses['/api/status'] = statusWith(Object.assign({}, baseTab, { site: 'prod' }));
    await window.refreshStatus();
    check('the install-key button is offered for a connected SSH-family session',
      !!installButton && installButton.hidden === false, String(installButton && installButton.hidden));

    responses['/api/status'] = statusWith(Object.assign({}, baseTab,
      { session: Object.assign({}, baseTab.session, { protocol: 'ftp' }) }));
    await window.refreshStatus();
    check('the install-key button is hidden for a session with no channel to run copyid',
      installButton.hidden === true, String(installButton.hidden));

    responses['/api/status'] = statusWith(Object.assign({}, baseTab, { connected: false }));
    await window.refreshStatus();
    check('the install-key button is hidden while the session is not connected',
      installButton.hidden === true, String(installButton.hidden));

    responses['/api/status'] = statusWith(Object.assign({}, baseTab, { is_local: true }));
    await window.refreshStatus();
    check('the install-key button is hidden for a local-to-local tab',
      installButton.hidden === true, String(installButton.hidden));

    /* The refusal is the page's own, before anything is asked of the server. */
    const ftpCopyCalls = count('/api/session/copyid');
    await window.openInstallVaultKey();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('the install flow refuses a session that cannot run copyid without asking the server',
      !doc.getElementById('sshKeyVaultModal').classList.contains('open') &&
        count('/api/session/copyid') === ftpCopyCalls &&
        lastLogLine().includes('SSH, SFTP or SCP'), lastLogLine());

    responses['/api/status'] = statusWith(Object.assign({}, baseTab, { site: 'prod' }));
    await window.refreshStatus();
    check('the install-key button returns for a connected SSH session',
      installButton.hidden === false, String(installButton.hidden));

    /* Declining the question reaches neither the server nor the store. */
    const declinesCopyCalls = count('/api/session/copyid');
    mockState.confirmResult = false;
    await openPickerAndChoose();
    mockState.confirmResult = true;
    check('declining the install sends nothing to the server and stores nothing',
      count('/api/session/copyid') === declinesCopyCalls && count('/api/vault/keys/use') === 0 &&
        !doc.getElementById('sshKeyVaultModal').classList.contains('open'));

    /* The stored-session path: install first, then point the site at the key. */
    responses['/api/session/copyid'] = { success: true,
      output: 'Public key installed in ~/.ssh/authorized_keys.' };
    responses['/api/vault/keys/use'] = { success: true, site: 'prod', reference: KEY, previous: null };
    confirmMessages.length = 0;
    await openPickerAndChoose();
    const copyCall = calls.filter(call => call.path === '/api/session/copyid').pop();
    const useCall = calls.filter(call => call.path === '/api/vault/keys/use').pop();
    check('the picker asks under an install heading, not the session dialog one',
      doc.getElementById('sshKeyVaultTitle').textContent === 'Choose the key to install on this server',
      doc.getElementById('sshKeyVaultTitle').textContent);
    check('the question names the key and the stored session that will use it',
      confirmMessages.length === 1 && confirmMessages[0].includes(LABEL) &&
        confirmMessages[0].includes('prod'), confirmMessages.join(' | '));
    check('the install sends the tab and the opaque vault reference, never key text',
      !!copyCall && body(copyCall).reference === KEY && body(copyCall).tab === 1 &&
        body(copyCall).keyfile === undefined, copyCall ? copyCall.options.body : 'no call');
    check('the stored session is then pointed at the installed key',
      !!useCall && body(useCall).site === 'prod' && body(useCall).reference === KEY &&
        count('/api/vault/keys/use') === 1, useCall ? useCall.options.body : 'no call');
    check('installing a key leaves the session dialog key field alone',
      doc.getElementById('siteKey').value === siteKeyBefore,
      doc.getElementById('siteKey').value);
    check('a successful install on a stored session says the next connection uses the key',
      toastText().includes(LABEL) && toastText().includes('prod') &&
        toastText().includes('next connection'), toastText());

    /* A refused install must not change any stored session: a site naming a key
     * the server has never heard of is worse than the site it replaced. */
    responses['/api/session/copyid'] = { success: false, error: 'Remote authorized_keys update failed.' };
    const refusedUseCalls = count('/api/vault/keys/use');
    await openPickerAndChoose();
    check('a refused install leaves every stored session alone and says why',
      count('/api/vault/keys/use') === refusedUseCalls &&
        lastLogLine().includes('Remote authorized_keys update failed'), lastLogLine());

    /* The key is on the server, so that half is reported beside the refusal
     * rather than instead of it. */
    responses['/api/session/copyid'] = { success: true, output: 'installed' };
    responses['/api/vault/keys/use'] = { success: false, error: "No stored session is named 'prod'." };
    await openPickerAndChoose();
    check('a stored session that could not be changed is reported next to the install that worked',
      lastLogLine().includes('No stored session is named') &&
        lastLogLine().includes('key is installed'), lastLogLine());

    /* The ad-hoc path: nothing is stored, so the second half is an offer. */
    responses['/api/status'] = statusWith(baseTab);
    await window.refreshStatus();
    responses['/api/vault/keys/use'] = { success: true };
    responses['/api/sessions/save'] = { success: true };
    const adhocUseCalls = count('/api/vault/keys/use');
    const adhocSaveCalls = count('/api/sessions/save');
    window.prompt = () => 'prod copy';
    confirmMessages.length = 0;
    await openPickerAndChoose();
    const saveCall = calls.filter(call => call.path === '/api/sessions/save').pop();
    const savedSession = saveCall ? body(saveCall).session : {};
    check('an ad-hoc connection asks for a name instead of inventing one',
      confirmMessages.length === 1 && !confirmMessages[0].includes('use it?'),
      confirmMessages.join(' | '));
    check('an ad-hoc connection saves itself as a new session naming the installed key',
      count('/api/sessions/save') === adhocSaveCalls + 1 && !!saveCall &&
        body(saveCall).name === 'prod copy' && savedSession.keyfile === KEY &&
        savedSession.host === '127.0.0.1', saveCall ? saveCall.options.body : 'no call');
    check('the new session carries the connection but no password to store',
      !('password' in savedSession) && !('key_passphrase' in savedSession) &&
        !('proxy_password' in savedSession), JSON.stringify(savedSession));
    check('an ad-hoc connection has no stored session to point at a key',
      count('/api/vault/keys/use') === adhocUseCalls, String(count('/api/vault/keys/use')));

    check('a kept ad-hoc connection reports both halves of what the button did',
      toastText().includes(LABEL) && toastText().includes('prod copy'), toastText());

    /* Declining the offer leaves the install exactly as it is: on the server. */
    window.prompt = () => null;
    const declinedSaveCalls = count('/api/sessions/save');
    await openPickerAndChoose();
    check('declining to keep an ad-hoc connection still reports the install and stores nothing',
      count('/api/sessions/save') === declinedSaveCalls &&
        toastText().includes('The public key was uploaded'), toastText());

    responses['/api/sessions/save'] = { success: false, error: 'A session name is required' };
    window.prompt = () => 'prod copy';
    await openPickerAndChoose();
    check('a new session that could not be saved is reported next to the install that worked',
      lastLogLine().includes('A session name is required') &&
        lastLogLine().includes('key is installed'), lastLogLine());

    window.closeModal('sshKeyVaultModal');
    window.prompt = savedPrompt;
    responses['/api/status'] = savedStatus;
    await window.refreshStatus();
    if (savedCopyId === undefined) delete responses['/api/session/copyid'];
    else responses['/api/session/copyid'] = savedCopyId;
    if (savedUseKey === undefined) delete responses['/api/vault/keys/use'];
    else responses['/api/vault/keys/use'] = savedUseKey;
    if (savedSave === undefined) delete responses['/api/sessions/save'];
    else responses['/api/sessions/save'] = savedSave;
  }

  {
    const state = window.eval('state');
    const savedTabs = state.tabs, savedActive = state.activeTab;
    const savedQueue = responses['/api/transfers'];
    const savedLocal = responses['/api/local/list'], savedRemote = responses['/api/remote/list'];
    const savedStatus = responses['/api/status'];
    // Status polling continues during this integration test. Keep the mocked
    // backend consistent with the simulated active tab and directories, so a
    // 15-second poll cannot replace them with an unrelated earlier fixture.
    responses['/api/status'] = { tabs: [{ id: 41, name: 'test', connected: true, is_local: false,
      local_dir: '/test/local', remote_dir: '/test/remote' }], active_tab: 41 };
    state.tabs = [{ id: 41, connected: true, is_local: false }];
    state.activeTab = 41;
    state.local.path = '/test/local';
    state.remote.path = '/test/remote';
    responses['/api/local/list'] = { success: true, path: '/test/local', entries: [
      { name: 'alpha', is_dir: false }, { name: 'apple', is_dir: false }, { name: 'beta', is_dir: false }
    ] };
    responses['/api/remote/list'] = { success: true, path: '/test/remote', entries: [
      { name: 'alpha', is_dir: false }, { name: 'apple', is_dir: false }
    ] };
    LOCAL_DIRS['/test/local'] = responses['/api/local/list'].entries;
    REMOTE_DIRS['/test/remote'] = responses['/api/remote/list'].entries;
    await window.loadLocal('/test/local');
    await window.loadRemote('/test/remote');
    for (const side of ['local', 'remote']) {
      window.focusPane(side);
      window.selectEntry(side, state[side].entries.find((e: JsonBody) => e.name === 'alpha'));
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'A', bubbles: true, cancelable: true }));
      check(side + ' letter navigation advances case-insensitively', state[side].selection.has('apple'));
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'a', bubbles: true, cancelable: true }));
      check(side + ' letter navigation wraps', state[side].selection.has('alpha'));
      doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'z', ctrlKey: true, bubbles: true }));
      check(side + ' letter navigation leaves shortcuts alone', state[side].selection.has('alpha'));
    }
    window.focusPane('local');
    state.local.filter = 'alpha';
    window.selectEntry('local', state.local.entries.find((e: JsonBody) => e.name === 'alpha'));
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'a', bubbles: true }));
    check('letter navigation skips filtered-out entries', state.local.selection.has('alpha'));
    state.local.filter = '';
    const input = doc.getElementById('localPathInput');
    input.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'a', bubbles: true }));
    check('letter navigation does not intercept text inputs', state.local.selection.has('alpha'));
    responses['/api/transfers'] = { transfers: [] };
    await window.refreshQueue();
    const localCalls = () => calls.filter(c => c.path === '/api/local/list').length;
    const remoteCalls = () => calls.filter(c => c.path === '/api/remote/list').length;
    let localCount = localCalls(), remoteCount = remoteCalls();
    responses['/api/transfers'] = { transfers: [
      { id: 8101, tab_id: 41, direction: 'upload', status: 'Completed', destination: '/test/remote/new' },
      { id: 8102, tab_id: 41, direction: 'download', status: 'Completed', destination: '/test/local/new' },
      { id: 8103, tab_id: 42, direction: 'upload', status: 'Completed', destination: '/test/remote/other' }
    ] };
    await window.refreshQueue();
    await wait(30);
    check('completed upload and download refresh only their visible destinations',
      localCalls() === localCount + 1 && remoteCalls() === remoteCount + 1);
    check('transfer destination refresh preserves selected entries',
      state.local.selection.has('alpha') && state.remote.selection.has('alpha'));
    localCount = localCalls(); remoteCount = remoteCalls();
    await window.refreshQueue();
    await wait(30);
    check('completed transfers do not repeatedly refresh folders', localCalls() === localCount && remoteCalls() === remoteCount);
    responses['/api/transfers'].transfers.push({ id: 8104, tab_id: 41, direction: 'upload', status: 'Completed', destination: '/elsewhere/new' });
    await window.refreshQueue();
    await wait(30);
    check('completed transfer does not navigate to a different destination', remoteCalls() === remoteCount && state.remote.path === '/test/remote',
      `remote calls ${remoteCalls()} (expected ${remoteCount}), path ${state.remote.path}`);
    delete LOCAL_DIRS['/test/local']; delete REMOTE_DIRS['/test/remote'];
    responses['/api/transfers'] = savedQueue;
    responses['/api/local/list'] = savedLocal;
    responses['/api/remote/list'] = savedRemote;
    responses['/api/status'] = savedStatus;
    state.tabs = savedTabs; state.activeTab = savedActive;
  }
};

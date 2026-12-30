import type { ClientHarness, InvokeArgs, JsonBody } from './harness.ts';
import type { PageElement } from '../support/page.ts';

export default async function runSuite(ctx: ClientHarness) {
  const {
    responses,
    calls, nativeCallbacks, nativeListeners,
    mockState, window, wait,
    check, text,
    doc,
  } = ctx;
  // ---- S3 options, transfer presets, encodings, external editor, XML logs, share cancel & workspace challenge ----
  {
    // 1. S3 advanced options & preset round-trip in Site Manager.
    window.openSiteManager();
    window.newSite();
    doc.getElementById('siteName').value = 's3-prod';
    doc.getElementById('siteProtocol').value = 's3';
    window.siteProtocolChanged();
    doc.getElementById('siteHost').value = 's3.amazonaws.com';
    doc.getElementById('siteUser').value = 'AKIAEXAMPLE';
    doc.getElementById('siteS3Region').value = 'eu-west-1';
    doc.getElementById('siteS3UrlStyle').value = 'path';
    doc.getElementById('siteS3StorageClass').value = 'STANDARD_IA';
    doc.getElementById('siteS3Acl').value = 'bucket-owner-full-control';
    doc.getElementById('siteS3Sse').value = 'aws:kms';
    doc.getElementById('siteS3KmsKey').value = 'alias/prod-key';
    doc.getElementById('siteS3Metadata').value = 'env=prod,team=ops';
    doc.getElementById('sitePreset').value = 'TextLogs';
    await window.saveSite();
    const s3Save = JSON.parse(calls.filter(c => c.path === '/api/sessions/save').pop()!.options.body);
    check('S3 advanced options and site preset are posted when saving a site',
      s3Save.session.protocol === 's3' &&
      s3Save.session.s3_region === 'eu-west-1' &&
      s3Save.session.s3_url_style === 'path' &&
      s3Save.session.s3_storage_class === 'STANDARD_IA' &&
      s3Save.session.s3_acl === 'bucket-owner-full-control' &&
      s3Save.session.s3_sse_algorithm === 'aws:kms' &&
      s3Save.session.s3_sse_kms_key_id === 'alias/prod-key' &&
      s3Save.session.s3_metadata === 'env=prod,team=ops' &&
      s3Save.session.preset === 'TextLogs');
    window.closeModal('siteModal');

    // 2. Transfer presets load, apply, save and delete.
    responses['/api/presets'] = {
      success: true,
      presets: [{ name: 'TextLogs', transfer: 'ascii', mask: '*.log', speed: 256, preserve_time: true, newer_only: true }]
    };
    responses['/api/presets/save'] = { success: true, preset: { name: 'TextLogs' } };
    responses['/api/presets/delete'] = { success: true };
    window.openTransferSettings();
    await window.loadTransferPresets();
    doc.getElementById('transferPresetSelect').value = 'TextLogs';
    window.selectTransferPreset();
    check('selecting a transfer preset populates transfer form fields',
      doc.getElementById('transferMode').value === 'ascii' &&
      doc.getElementById('transferMask').value === '*.log' &&
      doc.getElementById('transferSpeed').value === '256' &&
      doc.getElementById('transferNewerOnly').checked === true &&
      window.transferOptions().preset === 'TextLogs');
    doc.getElementById('transferPresetName').value = 'FastBin';
    doc.getElementById('transferMode').value = 'binary';
    await window.saveCurrentTransferPreset();
    const presetSaveCall = calls.filter(c => c.path === '/api/presets/save').pop();
    check('saving a transfer preset posts settings to /api/presets/save',
      !!presetSaveCall && JSON.parse(presetSaveCall.options.body).name === 'FastBin' &&
      JSON.parse(presetSaveCall.options.body).transfer === 'binary');
    await window.deleteSelectedTransferPreset();
    const presetDeleteCall = calls.filter(c => c.path === '/api/presets/delete').pop();
    check('deleting a transfer preset posts name to /api/presets/delete',
      !!presetDeleteCall && JSON.parse(presetDeleteCall.options.body).name === 'FastBin');
    await window.resetTransferSettings();
    window.closeModal('transferModal');
    delete responses['/api/presets'];
    delete responses['/api/presets/save'];
    delete responses['/api/presets/delete'];

    // 3. Editor encoding/EOL/BOM + External desktop editor + Search encoding.
    const prevStatus = responses['/api/status'];
    responses['/api/status'] = Object.assign({}, prevStatus, {
      supported_encodings: ['UTF-8', 'UTF-16LE', 'Windows-1252', 'Shift_JIS'],
      external_editor_supported: true
    });
    await window.refreshStatus();
    const prevRemoteEdit = responses['/api/remote/edit'];
    responses['/api/remote/edit'] = {
      success: true, path: '/tmp/slowremote/keep.txt', content: 'encoded\n',
      info: { size: 8, mtime: 1791875271, mtime_ns: '1791875271', encoding: 'Windows-1252', eol: 'crlf', bom: false }
    };
    await window.openEditor('/tmp/slowremote/keep.txt', 'remote', false);
    check('editor reflects encoding, line endings and external editor support',
      doc.getElementById('editorEncoding').value === 'Windows-1252' &&
      doc.getElementById('editorEol').value === 'crlf' &&
      doc.getElementById('editorExternalBtn').hidden === false);
    doc.getElementById('editorBom').checked = true;
    window.markDirty();
    await window.saveEditorFile();
    const encSaveCall = calls.filter(c => c.path === '/api/remote/save').pop()!;
    const encSaveBody = JSON.parse(encSaveCall.options.body);
    check('editor save forwards encoding, eol and bom metadata',
      encSaveBody.encoding === 'Windows-1252' && encSaveBody.eol === 'crlf' && encSaveBody.bom === true);
    responses['/api/editor/external'] = { success: true, id: 'ext-42', editor: 'code', is_remote: true };
    responses['/api/editor/external/close'] = { success: true };
    await window.openInExternalEditor();
    const extOpenCall = calls.filter(c => c.path === '/api/editor/external' && (c.options.method || 'GET').toUpperCase() === 'POST').pop();
    check('external editor button posts file to /api/editor/external and reveals stop button',
      !!extOpenCall && JSON.parse(extOpenCall.options.body).path === '/tmp/slowremote/keep.txt' &&
      doc.getElementById('editorExternalCloseBtn').hidden === false);
    await window.closeExternalEditorSession();
    const extCloseCall = calls.filter(c => c.path === '/api/editor/external/close').pop();
    check('closing external editor session posts id to /api/editor/external/close',
      !!extCloseCall && JSON.parse(extCloseCall.options.body).id === 'ext-42');
    window.closeEditor();
    responses['/api/status'] = Object.assign({}, prevStatus, {
      supported_encodings: ['utf-8', 'utf-16le', 'windows-1252']
    });
    await window.refreshStatus();
    responses['/api/remote/edit'] = { success: false, error: 'File is not valid UTF-8 binary/encoded text.' };
    await window.openEditor('/tmp/slowremote/legacy.txt', 'remote', false);
    check('undecodable file offers encoding retry without opening the editor',
      doc.getElementById('editorEncodingRetryModal').classList.contains('open') &&
      !doc.getElementById('editorModal').classList.contains('open') &&
      doc.getElementById('editorRetryEncoding').value === 'utf-8');
    doc.getElementById('editorRetryEncoding').value = 'windows-1252';
    responses['/api/remote/edit'] = { success: true, content: 'café',
      info: { encoding: 'windows-1252', eol: 'lf', bom: false, mtime: 123 } };
    await window.retryEditorEncoding();
    const retryCall = calls.filter(c => c.path === '/api/remote/edit').pop()!;
    check('retry opens with selected lowercase backend encoding',
      new URL(retryCall.url!, 'http://localhost').searchParams.get('encoding') === 'windows-1252' &&
      doc.getElementById('editorEncoding').value === 'windows-1252' &&
      !doc.getElementById('editorEncodingRetryModal').classList.contains('open'));
    window.markDirty();
    check('unchanged lowercase encoding is not dirty', doc.getElementById('editorStatus').textContent === 'No changes');
    doc.getElementById('editorEncoding').value = 'utf-16le';
    window.markDirty();
    responses['/api/remote/edit'] = { success: false, error: 'File is not valid UTF-8 binary/encoded text.' };
    await window.openEditor('/tmp/slowremote/other.txt', 'remote', false);
    window.cancelEditorEncodingRetry();
    check('cancelling another file retry preserves the open editor format',
      doc.getElementById('editorEncoding').value === 'utf-16le' &&
      doc.getElementById('editorStatus').textContent === 'Modified - not saved');
    doc.getElementById('editorEncoding').value = 'windows-1252';
    window.markDirty();
    window.closeEditor();
    await window.openNewFileInEditor('/tmp/slowremote/new-encoding.txt', 'remote');
    window.markDirty();
    const editCount = calls.filter(c => c.path === '/api/remote/edit').length;
    doc.getElementById('editorEncoding').value = 'windows-1252';
    await window.changeEditorEncoding();
    check('changing a new empty file encoding never tries to reload a nonexistent file',
      calls.filter(c => c.path === '/api/remote/edit').length === editCount &&
      doc.getElementById('editorEncoding').value === 'windows-1252');
    await window.saveEditorFile();
    const newEncodingSave = JSON.parse(calls.filter(c => c.path === '/api/remote/save').pop()!.options.body);
    check('new empty file saves selected encoding', newEncodingSave.create_only === true && newEncodingSave.encoding === 'windows-1252');
    window.closeEditor();
    window.openSearch();
    check('search defaults to backend lowercase utf-8', doc.getElementById('searchEncoding').value === 'utf-8');
    window.closeModal('searchModal');
    responses['/api/remote/edit'] = prevRemoteEdit;
    responses['/api/status'] = prevStatus;
    await window.refreshStatus();
    delete responses['/api/editor/external'];
    delete responses['/api/editor/external/close'];

    window.openSearch();
    doc.getElementById('searchContents').checked = true;
    window.toggleSearchContents();
    doc.getElementById('searchText').value = 'latin';
    doc.getElementById('searchEncoding').value = 'windows-1252';
    await window.runSearch();
    const encSearchCall = calls.filter(c => c.path === '/api/remote/search').pop();
    check('content search forwards selected text encoding',
      !!encSearchCall && JSON.parse(encSearchCall.options.body).encoding === 'windows-1252');
    window.closeModal('searchModal');

    // 4. Preferences XML log settings & XML log viewer/clear.
    await window.openPreferences();
    doc.getElementById('prefXmlLogEnabled').checked = true;
    doc.getElementById('prefXmlLogPath').value = 'audit-actions.xml';
    await window.savePreferences();
    const xmlPrefCall = calls.filter(c => c.path === '/api/preferences' && (c.options.method || 'GET').toUpperCase() === 'POST').pop()!;
    const xmlPrefBody = JSON.parse(xmlPrefCall.options.body);
    check('saving Preferences includes xml_log_enabled and xml_log_path',
      xmlPrefBody.preferences.xml_log_enabled === true &&
      xmlPrefBody.preferences.xml_log_path === 'audit-actions.xml');
    responses['/api/logs/xml'] = {
      success: true, enabled: true, exists: true, size: 64,
      path: '/tmp/cfg/audit-actions.xml', content: '<session><upload filename="/a"/></session>'
    };
    responses['/api/logs/xml/clear'] = { success: true };
    await window.openXmlLogViewer();
    check('XML log viewer renders XML log content and path',
      doc.getElementById('xmlLogModal').classList.contains('open') &&
      text('xmlLogContent').includes('<upload filename="/a"/>'));
    await window.clearXmlLogFile();
    check('clearing XML log posts /api/logs/xml/clear',
      calls.some(c => c.path === '/api/logs/xml/clear'));
    window.closeModal('xmlLogModal');
    delete responses['/api/logs/xml'];
    delete responses['/api/logs/xml/clear'];

    // 5. Android remote share staging progress & cancel.
    const origCore = window.SSHBossCore;
    let releaseShare = null as ((value?: unknown) => void) | null;
    responses['/api/android/share/status'] = {
      success: true, active: true, cancelled: false, files_done: 0, files_total: 1, bytes_done: 4096, bytes_total: 8192
    };
    responses['/api/android/share/cancel'] = { success: true };
    window.SSHBossCore = new Proxy(origCore, { get(target, key) {
      if (key === 'hostCapabilities') return () => target.hostCapabilities(window.__testHostCapabilities('android'));
      if (key === 'shareFiles') return () => new Promise(resolve => { releaseShare = resolve; });
      return Reflect.get(target, key);
    }});
    window.focusPane('remote');
    window.clearFocusedSelection();
    doc.getElementById('remoteFileList').children[0].click();
    const pendingShare = window.shareSelectedFiles();
    await new Promise(resolve => setTimeout(resolve, 20));
    await window.pollAndroidShareStatus();
    check('Android remote share opens progress modal and displays staged byte status',
      doc.getElementById('androidShareModal').classList.contains('open') &&
      text('androidShareProgressText').includes('1'));
    await window.cancelAndroidShare();
    check('cancelling Android share posts /api/android/share/cancel',
      calls.some(c => c.path === '/api/android/share/cancel'));
    if (releaseShare) releaseShare();
    await pendingShare;
    window.clearFocusedSelection();
    window.SSHBossCore = origCore;
    delete responses['/api/android/share/status'];
    delete responses['/api/android/share/cancel'];

    // 6. Workspace open surfaces pending SSH host-key challenge.
    const prevWsOpen = responses['/api/workspaces/open'];
    responses['/api/workspaces/open'] = {
      success: true, name: 'ops', opened: [], failed: [], active_tab: null,
      challenges: [{ tab: 88, host: 'ws-host.example', port: 22, role: 'destination', fingerprint: 'ssh-ed25519 SHA256:wschal' }]
    };
    await window.openWorkspace('ops');
    check('workspace open surfaces pending SSH host-key challenge modal',
      doc.getElementById('hostKeyModal').classList.contains('open') &&
      text('hostKeyFingerprint') === 'ssh-ed25519 SHA256:wschal');
    await window.cancelHostKey();
    responses['/api/workspaces/open'] = prevWsOpen;

    // 7. SAF joinPath escapes URI-reserved characters (`%`, `?`, `#`, `/`).
    const safJoined = window.joinPath(
      'content://com.android.externalstorage.documents/tree/primary%3ADownload',
      'budget_50%#1?.csv'
    );
    check('joinPath escapes reserved URI characters inside SAF document segments',
      safJoined === 'content://com.android.externalstorage.documents/tree/primary%3ADownload/document/budget_50%25%231%3F.csv');

    // 8. Native backup export with `saved_path` refreshes local pane without blob navigation.
    const prevBackupExport = responses['/api/backup/portable-export'];
    responses['/api/backup/portable-export'] = {
      success: true,
      filename: 'sshboss-full-backup-direct.sshbossbak',
      saved_path: '/tmp/slowlocal/sshboss-full-backup-direct.sshbossbak',
      data_base64: 'U1NIQkJBSzE='
    };
    const listsBeforeExport = calls.filter(c => c.path && c.path.startsWith('/api/local/list')).length;
    window.openFullBackup();
    await window.loadBackupSelection();
    doc.getElementById('fullBackupPassword').value = 'direct-save-password';
    doc.getElementById('fullBackupConfirm').value = 'direct-save-password';
    await window.exportFullBackup();
    const directExportCall = calls.filter(c => c.path === '/api/backup/portable-export').pop();
    const listsAfterExport = calls.filter(c => c.path && c.path.startsWith('/api/local/list')).length;
    check('full backup passes save_dir and refreshes local pane when saved_path is returned',
      directExportCall &&
      typeof JSON.parse(directExportCall.options.body).save_dir === 'string' &&
      listsAfterExport > listsBeforeExport &&
      text('fullBackupStatus').includes('Encrypted backup download started.'));
    window.closeFullBackup();
    responses['/api/backup/portable-export'] = prevBackupExport;

    // 9. Local checksum modal posts /api/local/checksum with local_dir, algorithm, and names.
    const prevPromptForCs = window.prompt;
    window.prompt = () => 'sha-256';
    responses['/api/local/checksum'] = {
      success: true,
      algorithm: 'sha-256',
      results: [{ name: 'local-a.txt', checksum: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' }]
    };
    window.focusPane('local');
    window.clearFocusedSelection();
    const localFileRow = Array.from<PageElement>(doc.getElementById('localFileList').children)
      .find(el => el.dataset && el.dataset.name && el.dataset.name !== '..' && el.dataset.dir !== '1');
    if (localFileRow) localFileRow.click();
    await window.openChecksum();
    const localCsCall = calls.filter(c => c.path === '/api/local/checksum').pop();
    check('local checksum posts /api/local/checksum and opens checksum modal',
      localCsCall &&
      JSON.parse(localCsCall.options.body).algorithm === 'sha-256' &&
      Array.isArray(JSON.parse(localCsCall.options.body).names) &&
      JSON.parse(localCsCall.options.body).names.length === 1 &&
      doc.getElementById('propertiesModal').classList.contains('open') &&
      text('propertiesBody').includes('0123456789abcdef'));
    window.closeModal('propertiesModal');
    window.clearFocusedSelection();
    window.prompt = prevPromptForCs;
    delete responses['/api/local/checksum'];

    // 10. Byte-drop conflict on /api/local/drop asks for overwrite approval and retries with overwrite='overwrite'.
    const origTauriInvoke = window.__TAURI_INTERNALS__.invoke;
    const localDropBodies: JsonBody[] = [];
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      const envelope = args && args.envelope;
      if (envelope && envelope.path === '/api/local/drop') {
        localDropBodies.push(envelope.body);
        if (!envelope.body.overwrite) {
          return {
            status: 409,
            payload: {
              success: false,
              conflicts: ['dup.txt']
            }
          };
        }
        return { status: 200, payload: { success: true } };
      }
      return origTauriInvoke(cmd, args);
    };
    const prevConfirm = mockState.confirmResult;
    mockState.confirmResult = true;
    await window.saveLocalDesktopFile(new window.File(['hello'], 'dup.txt'), 'dup.txt');
    check('local byte-drop 409 conflict retries with overwrite approval',
      localDropBodies.length === 2 &&
      !localDropBodies[0].overwrite &&
      localDropBodies[1].overwrite === 'overwrite');
    mockState.confirmResult = prevConfirm;
    window.__TAURI_INTERNALS__.invoke = origTauriInvoke;

    // 11. External editor close conflict prompts before retrying with force=true.
    let closeCalls: JsonBody[] = [];
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      const envelope = args && args.envelope;
      if (envelope && envelope.path === '/api/editor/external/close') {
        closeCalls.push(envelope.body);
        if (!envelope.body.force) {
          return {
            status: 400,
            payload: { success: false, error: 'Remote file changed while open.' }
          };
        }
        return { status: 200, payload: { success: true } };
      }
      return origTauriInvoke(cmd, args);
    };
    await window.openEditor('/tmp/slowremote/keep.txt', 'remote', false);
    responses['/api/editor/external'] = { success: true, id: 404, editor: 'nvim', staged_path: '/tmp/ext-404/keep.txt' };
    await window.openInExternalEditor();
    mockState.confirmResult = true;
    await window.closeExternalEditorSession();
    check('external editor close conflict confirms and retries with force=true',
      closeCalls.length === 2 &&
      closeCalls[0].id === 404 && !closeCalls[0].force &&
      closeCalls[1].id === 404 && closeCalls[1].force === true);
    mockState.confirmResult = prevConfirm;
    window.__TAURI_INTERNALS__.invoke = origTauriInvoke;
    window.closeEditor();
    delete responses['/api/editor/external'];

    // 12. Native desktop drop onto right pane of a dual-local tab routes target='local' to state.remote.path.
    const prevDropTransport = window.SSHBossTransport;
    let capturedDropRequest: any = null;
    window.SSHBossTransport = new Proxy(prevDropTransport, { get(target, key) {
      if (key === 'post') {
        return async (endpoint: string, payload: JsonBody) => {
          capturedDropRequest = { endpoint, payload };
          return { success: true };
        };
      }
      const value = Reflect.get(target, key, target);
      return typeof value === 'function' ? value.bind(target) : value;
    }});
    const prevStatusResp = responses['/api/status'];
    responses['/api/status'] = Object.assign({}, prevStatusResp, {
      connected: true,
      active_tab: 99,
      tabs: [{ id: 99, name: 'Local', connected: true, is_local: true, local_dir: '/tmp/slowlocal', remote_dir: '/tmp/otherlocal', protocol: 'local' }]
    });
    const prevRemoteListResp = responses['/api/remote/list'];
    responses['/api/remote/list'] = { path: '/tmp/otherlocal', entries: [] };
    await window.refreshStatus();
    await window.loadRemote('/tmp/otherlocal');
    const listener = nativeListeners.find(item => item.event === 'native:file-drop')!;
    check('native event listener registers a Tauri callback ID', !!listener && nativeCallbacks.has(listener.handler));
    const originalHitTest = window.document.elementFromPoint;
    const originalRatio = Object.getOwnPropertyDescriptor(window, 'devicePixelRatio');
    Object.defineProperty(window, 'devicePixelRatio', { configurable: true, value: 2 });
    let hitPoint;
    window.document.elementFromPoint = (x, y) => { hitPoint = [x, y]; return window.document.getElementById('remotePane'); };
    nativeCallbacks.get(listener.handler)!({ payload: { paths: ['/tmp/desktop-note.txt'], position: { x: 40, y: 60 } } });
    await new Promise(resolve => setTimeout(resolve, 20));
    check('native event routes physical coordinates to the pane in CSS pixels',
      hitPoint && hitPoint[0] === 20 && hitPoint[1] === 30 && capturedDropRequest &&
      capturedDropRequest.endpoint === '/api/local/drop' &&
      capturedDropRequest.payload.local_dir === '/tmp/otherlocal');
    window.document.elementFromPoint = originalHitTest;
    if (originalRatio) Object.defineProperty(window, 'devicePixelRatio', originalRatio);
    capturedDropRequest = null;
    nativeCallbacks.get(listener.handler)!({ payload: { paths: ['/tmp/desktop-note.txt'], side: 'remote' } });
    await new Promise(resolve => setTimeout(resolve, 20));
    check('dual-local native drop onto right pane uses local endpoint and right-pane directory',
      capturedDropRequest &&
      capturedDropRequest.endpoint === '/api/local/drop' &&
      capturedDropRequest.payload.local_dir === '/tmp/otherlocal');
    window.SSHBossTransport = prevDropTransport;
    responses['/api/status'] = prevStatusResp;
    responses['/api/remote/list'] = prevRemoteListResp;
    await window.refreshStatus();

    // 13. Windows & SAF parent-path navigation + local directory search (`/api/local/search`).
    check('localParentPath navigates Windows drive paths without corrupting to /',
      window.localParentPath('C:\\Users\\alice\\Documents') === 'C:\\Users\\alice' &&
      window.localParentPath('C:\\Users') === 'C:\\' &&
      window.localParentPath('C:\\') === 'C:\\');
    check('localParentPath preserves encoded Android SAF document URIs',
      window.localParentPath('content://com.android.externalstorage.documents/tree/primary%3ADownload/document/primary%3ADownload%2Fnotes%2Ftodo.txt') ===
      'content://com.android.externalstorage.documents/tree/primary%3ADownload');

    const prevLocalList = responses['/api/local/list'];
    let lastLocalListPath = null;
    responses['/api/local/search'] = {
      success: true,
      matches: [{
        path: 'C:\\Users\\alice\\Documents\\todo.txt',
        name: 'todo.txt',
        is_dir: false,
        size: 42,
        line: 3,
        snippet: 'ship release'
      }],
      scanned: 2,
      skipped: 0,
      bytes_scanned: 128,
      truncated: false
    };
    const origInvokeSearch = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path.startsWith('/api/local/list')) {
        const q = args.envelope.path.split('?')[1] || '';
        const params = new URLSearchParams(q);
        lastLocalListPath = params.get('path');
        return {
          status: 200,
          payload: { path: lastLocalListPath, entries: [{ name: 'todo.txt', is_dir: false, size: 42, permissions: '-rw-r--r--', date: '2026-11-20' }] }
        };
      }
      return origInvokeSearch(cmd, args);
    };
    window.openSearch('local');
    check('openSearch("local") selects local target and populates local path',
      doc.getElementById('searchTarget').value === 'local' &&
      doc.getElementById('searchModalTitle').textContent.indexOf('local') >= 0);
    doc.getElementById('searchPath').value = 'C:\\Users\\alice';
    doc.getElementById('searchPattern').value = '*.txt|node_modules/';
    doc.getElementById('searchContents').checked = true;
    window.toggleSearchContents();
    doc.getElementById('searchText').value = 'ship';
    await window.runSearch();
    const localSearchCall = calls.filter(c => c.path === '/api/local/search').pop();
    check('local search posts to /api/local/search with pattern and content query',
      !!localSearchCall &&
      JSON.parse(localSearchCall.options.body).path === 'C:\\Users\\alice' &&
      JSON.parse(localSearchCall.options.body).pattern === '*.txt|node_modules/' &&
      JSON.parse(localSearchCall.options.body).content_query === 'ship');
    const firstMatchRow = doc.getElementById('searchResults').children[0];
    firstMatchRow.dispatchEvent(new window.MouseEvent('dblclick', { bubbles: true }));
    await wait(0);
    check('double-clicking a Windows local search result navigates local pane to Windows parent directory',
      lastLocalListPath === 'C:\\Users\\alice\\Documents');
    window.__TAURI_INTERNALS__.invoke = origInvokeSearch;
    responses['/api/local/list'] = prevLocalList;
    delete responses['/api/local/search'];
    await window.loadLocal('/tmp/slowlocal');

    // 14. Symlinks (`is_symlink` / `broken_link`), mtime date fallback, offline local chmod/link,
    // Windows `joinPath` + `navigateSync`, `transportShim`, Site Manager secret placeholders,
    // modal shortcut isolation, and embedded terminal Escape / selection copy / UTF-8 command.
    const pageState = window.eval('state');
    check('joinPath formats Windows drive roots and subdirectories cleanly',
      window.joinPath('C:\\', 'Users') === 'C:\\Users' &&
      window.joinPath('C:\\Users\\', 'alice') === 'C:\\Users\\alice' &&
      window.joinPath('C:/Users', 'alice') === 'C:/Users/alice');

    const shimReply = await window.transportShim().post('/api/local/mkdir', { name: 'shim_test' });
    check('transportShim preserves parsed JSON reply objects on POST',
      !!shimReply && shimReply.success === true);

    // Render `is_symlink` + `broken_link` + `mtime` (with empty `date`) in local pane.
    const savedLocalEntries = pageState.local.entries.slice();
    pageState.local.entries = [
      { name: 'dangling.lnk', size: 0, is_dir: false, is_symlink: true, broken_link: true, date: '', mtime: 1700000000, permissions: 'lrwxrwxrwx', owner: '1000', group: '1000' },
      { name: 'dir_alias', size: 0, is_dir: true, is_symlink: true, broken_link: false, date: '2026-11-20 12:00', mtime: 1700000000, permissions: 'lrwxrwxrwx', owner: '1000', group: '1000' },
      ...savedLocalEntries
    ];
    window.renderPane('local');
    const danglingRow = Array.from(doc.querySelectorAll('#localFileList tr')).find(r => r.dataset.name === 'dangling.lnk');
    const dirAliasRow = Array.from(doc.querySelectorAll('#localFileList tr')).find(r => r.dataset.name === 'dir_alias');
    check('local broken symlink renders link icon, broken-link class and mtime fallback date',
      !!danglingRow &&
      danglingRow.classList.contains('broken-link') &&
      danglingRow.children[0].textContent.includes('🔗') &&
      danglingRow.children[0].textContent.includes('(broken link)') &&
      danglingRow.children[2].textContent.trim().length > 0);
    check('directory symlink renders symlink icon instead of plain folder icon',
      !!dirAliasRow && dirAliasRow.children[0].textContent.includes('🔗'));

    window.focusPane('local');
    pageState.local.selection = new Set(['dangling.lnk']);
    await window.openProperties();
    const propHtml = doc.getElementById('propertiesBody').textContent;
    check('local Properties identifies broken symlink, owner:group and missing-target hint',
      propHtml.includes('Symbolic link') &&
      propHtml.includes('The file this link points at does not exist.'));
    window.closeModal('propertiesModal');

    // Delete a remote directory symlink (`is_dir: true, is_symlink: true`): payload must send `is_dir: false`.
    const savedRemoteEntries = pageState.remote.entries.slice();
    pageState.remote.entries = [
      { name: 'remote_dir_link', size: 0, is_dir: true, is_symlink: true, broken_link: false, date: '2026-11-20 12:00', mtime: 1700000000, permissions: 'lrwxrwxrwx' }
    ];
    pageState.remote.selection = new Set(['remote_dir_link']);
    const prevDelConfirm = mockState.confirmResult;
    mockState.confirmResult = true;
    responses['/api/remote/delete'] = { success: true };
    await window.deletePrompt('remote');
    const remoteDelCall = calls.filter(c => c.path === '/api/remote/delete').pop();
    const remoteDelBody = remoteDelCall ? JSON.parse(remoteDelCall.options.body) : {};
    check('deleting a remote directory symlink does not ask for a tree delete',
      Array.isArray(remoteDelBody.names) &&
      remoteDelBody.names.length === 1 &&
      remoteDelBody.names[0] === 'remote_dir_link' &&
      remoteDelBody.recursive === undefined);
    mockState.confirmResult = prevDelConfirm;
    pageState.remote.entries = savedRemoteEntries;

    // Offline local `applyPropertiesRights` and `promptLink` work without an active remote tab.
    const savedTabs = pageState.tabs.slice();
    const savedActiveTab = pageState.activeTab;
    pageState.tabs = [];
    pageState.activeTab = null;
    await window.openProperties();
    doc.getElementById('propertiesMode').value = '0640';
    responses['/api/local/chmod'] = { success: true };
    await window.applyPropertiesRights('local', ['a.txt']);
    const offlineChmodCall = calls.filter(c => c.path === '/api/local/chmod').pop();
    check('local applyPropertiesRights works offline when no remote tab is open',
      !!offlineChmodCall && JSON.parse(offlineChmodCall.options.body).permissions === '0640');
    window.closeModal('propertiesModal');

    const prevPromptAnswer = window.prompt;
    window.prompt = () => 'a_offline.lnk';
    pageState.local.entries = savedLocalEntries;
    pageState.local.selection = new Set(['a.txt']);
    responses['/api/local/link'] = { success: true };
    await window.promptLink('local');
    const offlineLinkCall = calls.filter(c => c.path === '/api/local/link').pop();
    check('local promptLink works offline when no remote tab is open',
      !!offlineLinkCall && JSON.parse(offlineLinkCall.options.body).name === 'a_offline.lnk');
    window.prompt = prevPromptAnswer;
    pageState.tabs = savedTabs;
    pageState.activeTab = savedActiveTab;

    // Windows synchronized browsing (`navigateSync` with `..` on remote side navigates Windows local parent).
    const prevSyncLocalPath = pageState.local.path;
    const prevSyncRemotePath = pageState.remote.path;
    pageState.local.path = 'C:\\Users\\alice\\project';
    pageState.remote.path = '/srv/alice/project';
    let syncedLocalTarget = null;
    const origSyncInvoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path.startsWith('/api/local/list')) {
        const params = new URLSearchParams(args.envelope.path.split('?')[1] || '');
        syncedLocalTarget = params.get('path');
        return { status: 200, payload: { path: syncedLocalTarget, entries: [] } };
      }
      return origSyncInvoke(cmd, args);
    };
    await window.navigateSync('remote', { name: '..', path: '/srv/alice' });
    check('navigateSync uses localParentPath on Windows local counterpart instead of corrupting to /',
      syncedLocalTarget === 'C:\\Users\\alice');
    window.__TAURI_INTERNALS__.invoke = origSyncInvoke;
    pageState.local.path = prevSyncLocalPath;
    pageState.remote.path = prevSyncRemotePath;
    await window.loadLocal('/tmp/slowlocal');
    await window.loadRemote('/tmp/slowremote');

    // Site Manager stored secret placeholders for tunnel password, tunnel passphrase, and proxy password.
    window.fillSiteForm({
      name: 'tunneled-site',
      protocol: 'sftp',
      host: 'example.com',
      port: 22,
      tunnel: true,
      tunnel_error: 'Tunnel credentials need attention',
      has_tunnel_password: true,
      has_tunnel_passphrase: true,
      has_proxy_password: true
    });
    check('fillSiteForm sets stored-secret placeholders for tunnel and proxy credentials',
      doc.getElementById('siteTunnelPass').placeholder.includes('stored') &&
      doc.getElementById('siteTunnelPassphrase').placeholder.includes('stored') &&
      doc.getElementById('siteProxyPassword').placeholder.includes('stored'));
    check('Site Manager retains a stored tunnel error until a credential is edited',
      window.currentSiteForm().tunnel_error === 'Tunnel credentials need attention');
    doc.getElementById('siteTunnelPass').dispatchEvent(new window.Event('input', { bubbles: true }));
    check('editing the tunnel password clears the stored tunnel error',
      window.currentSiteForm().tunnel_error === '');
    window.fillSiteForm({
      name: 'tunneled-site',
      protocol: 'sftp',
      host: 'example.com',
      port: 22,
      tunnel: true,
      tunnel_error: 'Tunnel credentials need attention',
      has_tunnel_password: true,
      has_tunnel_passphrase: true,
      has_proxy_password: true
    });
    doc.getElementById('siteTunnelPassphrase').dispatchEvent(new window.Event('input', { bubbles: true }));
    check('editing the tunnel passphrase also clears the stored tunnel error',
      window.currentSiteForm().tunnel_error === '');

    // Modal shortcut isolation: openModal moves focus into the modal, and Backspace / F8 on activeElement do not mutate background panes.
    doc.getElementById('localPane').focus();
    window.openModal('siteModal');
    check('openModal moves activeElement inside the opened modal dialog',
      doc.getElementById('siteModal').contains(doc.activeElement));
    const localPathBeforeModalKey = pageState.local.path;
    const deleteCallsBeforeModalKey = calls.filter(c => c.path === '/api/local/delete' || c.path === '/api/remote/delete').length;
    doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Backspace', bubbles: true, cancelable: true }));
    doc.activeElement.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F8', bubbles: true, cancelable: true }));
    await wait(30);
    check('background Commander shortcuts do not fire while a modal dialog holds focus',
      pageState.local.path === localPathBeforeModalKey &&
      calls.filter(c => c.path === '/api/local/delete' || c.path === '/api/remote/delete').length === deleteCallsBeforeModalKey);
    window.closeModal('siteModal');

    // Embedded terminal UTF-8 initialCommand + Escape forwarded to PTY + Ctrl+C copies canvas selection.
    const prevTermCore = window.SSHBossCore;
    const prevSessionTerm = responses['/api/session/terminal'];
    const prevTermInput = responses['/api/terminal/input'];
    const prevTermFrame = responses['/api/terminal/frame'];
    const prevTermClose = responses['/api/terminal/close'];
    let copiedEmbeddedText = '';
    let mockEmbeddedSelection: string | null = null;
    window.SSHBossCore = new Proxy(prevTermCore, {
      get(target, key) {
        if (key === 'hostCapabilities') {
          return () => target.hostCapabilities(window.__testHostCapabilities('android'));
        }
        if (key === 'terminalWindow') {
          return (opts: JsonBody) => ({
            get selection() { return mockEmbeddedSelection; },
            handleKey(ev: KeyboardEvent) {
              if (ev.key === 'Escape') {
                ev.preventDefault();
                void window.SSHBossTransport.request('POST', '/api/terminal/input', {
                  terminal: opts.terminal, data: window.btoa('\x1b'), cols: 80, rows: 24
                });
                return true;
              }
              return false;
            },
            async copySelection() {
              copiedEmbeddedText = String(mockEmbeddedSelection || '');
              mockEmbeddedSelection = null;
              return copiedEmbeddedText;
            },
            async clearSelection() { mockEmbeddedSelection = null; },
            start() { return Promise.resolve(true); },
            write() {},
            stop() {},
            async close() {},
          });
        }
        const value = Reflect.get(target, key);
        return typeof value === 'function' ? value.bind(target) : value;
      }
    });
    responses['/api/session/terminal'] = { success: true, terminal: 777, transport: 'ssh' };
    responses['/api/terminal/input'] = { success: true };
    responses['/api/terminal/frame'] = { success: true, dirty: false, alive: true };
    responses['/api/terminal/close'] = { success: true };
    const termInputCountBefore = calls.filter(c => c.path === '/api/terminal/input').length;
    const openedUtf8Term = await window.openTerminal(null, false, 'echo "สวัสดี"');
    const termInputsAfterOpen = calls.filter(c => c.path === '/api/terminal/input');
    const initialCmdDecoded = termInputsAfterOpen.length > termInputCountBefore
      ? Buffer.from(JSON.parse(termInputsAfterOpen[termInputsAfterOpen.length - 1].options.body).data, 'base64').toString('utf8')
      : '';
    check('openTerminal encodes UTF-8 initialCommand safely via utf8ToBase64',
      openedUtf8Term === true && initialCmdDecoded === 'echo "สวัสดี"\n');
    const termInputCountBeforeEsc = calls.filter(c => c.path === '/api/terminal/input').length;
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    await wait(40);
    const termInputsAfterEsc = calls.filter(c => c.path === '/api/terminal/input');
    const escDecoded = termInputsAfterEsc.length > termInputCountBeforeEsc
      ? Buffer.from(JSON.parse(termInputsAfterEsc[termInputsAfterEsc.length - 1].options.body).data, 'base64').toString('utf8')
      : '';
    check('Escape inside active embedded terminal sends ESC to PTY without closing terminalModal',
      doc.getElementById('terminalModal').classList.contains('open') && escDecoded === '\x1b');
    mockEmbeddedSelection = 'selected canvas output';
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'c', ctrlKey: true, bubbles: true, cancelable: true }));
    await wait(30);
    check('Ctrl+C inside embedded terminal copies active canvas selection instead of sending SIGINT',
      copiedEmbeddedText === 'selected canvas output');
    const prevPromptEmbedded = window.prompt;
    const embeddedPrompts = [];
    window.prompt = question => { embeddedPrompts.push(question); return null; };
    const disconnectsBeforeEmbeddedF10 = calls.filter(c => c.path === '/api/session/disconnect').length;
    if (doc.activeElement && doc.activeElement !== doc.body && typeof doc.activeElement.blur === 'function') {
      doc.activeElement.blur();
    }
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: '-', bubbles: true, cancelable: true }));
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: '+', bubbles: true, cancelable: true }));
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'F10', bubbles: true, cancelable: true }));
    await wait(30);
    window.prompt = prevPromptEmbedded;
    check('Commander shortcuts (-, +, F10) never fire behind an open terminal modal even when body holds focus',
      embeddedPrompts.length === 0 &&
      calls.filter(c => c.path === '/api/session/disconnect').length === disconnectsBeforeEmbeddedF10);
    window.showTerminalCopyHelp();
    check('showTerminalCopyHelp opens #terminalHelpModal above #terminalModal',
      doc.getElementById('terminalHelpModal').classList.contains('open') &&
      doc.getElementById('terminalModal').classList.contains('open'));
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    await wait(20);
    check('Escape closes #terminalHelpModal while keeping #terminalModal open',
      !doc.getElementById('terminalHelpModal').classList.contains('open') &&
      doc.getElementById('terminalModal').classList.contains('open'));
    window.closeTerminal();
    await wait(40);
    window.SSHBossCore = prevTermCore;
    responses['/api/session/terminal'] = prevSessionTerm;
    responses['/api/terminal/input'] = prevTermInput;
    responses['/api/terminal/frame'] = prevTermFrame;
    responses['/api/terminal/close'] = prevTermClose;
  }

  // ---- Completed features: WebDAV ETag preconditions, external editor live sync, local tabs, Mark menu & site warnings ----
  {
    // Ensure a connected active remote tab is present for these checks.
    responses['/api/status'] = {
      external_editor_supported: true,
      tabs: [{
        id: 1,
        name: 'dav-main',
        connected: true,
        is_local: false,
        local_dir: '/work/local',
        remote_dir: '/remote/dav',
        session: { protocol: 'sftp', host: 'srv.example.test', port: 22 }
      }],
      active_tab: 1,
    };
    await window.eval('refreshStatus()');
    window.eval('state.externalEditorSupported = true');

    // 1. WebDAV ETag preconditions in #davToolsModal.
    window.openDavTools();
    doc.getElementById('davResourceName').value = 'report.xml';
    responses['/api/dav/etag'] = { success: true, path: '/remote/dav/report.xml', etag: '"v42"', missing: false };
    await window.getDavEtag();
    check('WebDAV Get ETag populates #davEtagValue and status',
      doc.getElementById('davEtagValue').value === '"v42"' &&
      doc.getElementById('davToolsStatus').textContent.includes('"v42"'));

    responses['/api/dav/etag'] = { success: true, path: '/remote/dav/report.xml', action: 'match', etag: '"v42"' };
    await window.setDavEtagPrecondition('match');
    const davMatchBody = JSON.parse(calls.filter(c => c.path === '/api/dav/etag').pop()!.options.body);
    check('WebDAV Require If-Match posts action=match and etag',
      davMatchBody.action === 'match' && davMatchBody.etag === '"v42"' && davMatchBody.name === 'report.xml');

    responses['/api/dav/etag'] = { success: true, path: '/remote/dav/report.xml', action: 'nomatch', etag: '"v42"' };
    await window.setDavEtagPrecondition('nomatch');
    const davNoMatchBody = JSON.parse(calls.filter(c => c.path === '/api/dav/etag').pop()!.options.body);
    check('WebDAV Require If-None-Match posts action=nomatch and etag',
      davNoMatchBody.action === 'nomatch' && davNoMatchBody.etag === '"v42"');

    responses['/api/dav/etag'] = { success: true, path: '/remote/dav/report.xml', action: 'clear' };
    await window.clearDavEtagPrecondition();
    const davClearBody = JSON.parse(calls.filter(c => c.path === '/api/dav/etag').pop()!.options.body);
    check('WebDAV Clear ETag rule posts action=clear',
      davClearBody.action === 'clear' && doc.getElementById('davToolsStatus').textContent.includes('Cleared'));
    window.closeModal('davToolsModal');
    delete responses['/api/dav/etag'];

    // 2. External editor Sync now & live reload when upload_count increments.
    responses['/api/remote/edit'] = {
      success: true,
      content: 'initial line\n',
      info: { size: 13, mtime: 1700000000, encoding: 'UTF-8', eol: 'lf', bom: false }
    };
    responses['/api/editor/external'] = { success: true, id: 'ext-99', editor: 'nvim', sessions: [{ id: 'ext-99', editor: 'nvim', upload_count: 0 }] };
    await window.openEditor('/remote/dav/notes.txt', 'remote', false);
    await window.openInExternalEditor();
    check('opening external editor reveals Sync now button',
      doc.getElementById('editorExternalSyncBtn').hidden === false &&
      doc.getElementById('editorExternalCloseBtn').hidden === false);

    responses['/api/remote/edit'] = {
      success: true,
      content: 'updated from external sync\n',
      info: { size: 27, mtime: 1700000005, encoding: 'UTF-8', eol: 'lf', bom: false }
    };
    responses['/api/editor/external/sync'] = { success: true, uploaded: true };
    responses['/api/editor/external'] = { success: true, sessions: [{ id: 'ext-99', editor: 'nvim', upload_count: 1 }] };
    await window.syncExternalEditorNow();
    const extSyncCall = calls.filter(c => c.path === '/api/editor/external/sync').pop();
    check('Sync now posts /api/editor/external/sync, reloads clean buffer and preserves externalId',
      !!extSyncCall &&
      JSON.parse(extSyncCall.options.body).id === 'ext-99' &&
      window.getEditorValue() === 'updated from external sync\n' &&
      window.eval('state.editor.externalId') === 'ext-99');

    responses['/api/remote/edit'] = {
      success: true,
      content: 'background watcher save\n',
      info: { size: 24, mtime: 1700000010, encoding: 'UTF-8', eol: 'lf', bom: false }
    };
    responses['/api/editor/external'] = { success: true, sessions: [{ id: 'ext-99', editor: 'nvim', upload_count: 2 }] };
    await window.pollExternalEditorSessions();
    check('pollExternalEditorSessions reloads clean editor buffer when upload_count increments',
      window.getEditorValue() === 'background watcher save\n' &&
      window.eval('state.editor.externalId') === 'ext-99');
    responses['/api/editor/external/close'] = { success: true };
    await window.closeEditor();
    delete responses['/api/editor/external/sync'];

    // 3. New local-to-local tab quick action (/api/tabs/local), picked not prompted.
    responses['/api/local/roots'] = { success: true, roots: [
      { path: '/tmp/slowlocal', label: 'Slow local', kind: 'posix', read_only: false },
    ] };
    responses['/api/tabs/local'] = {
      success: true,
      tab: { id: 42, name: 'local ↔ backups', is_local: true, connected: true, local_dir: '/work/local', remote_dir: '/var/backups' }
    };
    responses['/api/status'] = {
      external_editor_supported: true,
      tabs: [
        { id: 1, name: 'dav-main', connected: true, is_local: false, local_dir: '/work/local', remote_dir: '/remote/dav', session: { protocol: 'sftp', host: 'srv.example.test', port: 22 } },
        { id: 42, name: 'local ↔ backups', connected: true, is_local: true, local_dir: '/work/local', remote_dir: '/var/backups', session: { protocol: 'local', local_dir: '/work/local', other_local_dir: '/var/backups' } }
      ],
      active_tab: 42,
    };
    const origInvokeForPicker = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path.startsWith('/api/local/list')) {
        return { status: 200, payload: { success: true, path: '/tmp/slowlocal', entries: [
          { name: 'sub', is_dir: true, size: 0, mtime: 0, permissions: 'drwxr-xr-x' },
          { name: 'a.txt', is_dir: false, size: 1, mtime: 0, permissions: '-rw-r--r--' },
        ] } };
      }
      return origInvokeForPicker(cmd, args);
    };
    await window.openNewLocalTabPrompt();
    const findPickerRow = () => Array.from(doc.querySelectorAll('.folder-picker-row'))
      .find(row => row.textContent === 'sub');
    let pickerRow = findPickerRow();
    for (let waited = 0; !pickerRow && waited < 3000; waited += 25) {
      await new Promise(resolve => setTimeout(resolve, 25));
      pickerRow = findPickerRow();
    }
    check('new local tab opens the folder picker instead of a text prompt',
      doc.getElementById('folderPickerModal')!.classList.contains('open') && !!pickerRow,
      `modal=${doc.getElementById('folderPickerModal')?.className} rows=${doc.querySelectorAll('.folder-picker-row').length} ` +
      `status=${text('folderPickerStatus')} path=${text('folderPickerPath')}`);
    pickerRow?.click();
    await new Promise(resolve => setTimeout(resolve, 60));
    doc.getElementById('folderPickerChooseBtn')!.click();
    let localTabCall = calls.filter(c => c.path === '/api/tabs/local').pop();
    for (let waited = 0; waited < 3000 && !(localTabCall && window.eval('state.activeTab') === 42); waited += 25) {
      await new Promise(resolve => setTimeout(resolve, 25));
      localTabCall = calls.filter(c => c.path === '/api/tabs/local').pop();
    }
    await wait(60);
    check('openNewLocalTabPrompt posts /api/tabs/local and activates the new dual-local tab',
      !!localTabCall &&
      JSON.parse(localTabCall.options.body).other_local_dir === '/tmp/slowlocal' &&
      window.eval('state.activeTab') === 42,
      `call=${localTabCall ? localTabCall.options.body : '<none>'} activeTab=${window.eval('state.activeTab')} ` +
      `modal=${doc.getElementById('folderPickerModal')?.className} path=${text('folderPickerPath')}`);
    // Switch active tab back to SSH tab 1 for Remote Desktop tests.
    responses['/api/status'].active_tab = 1;
    await window.eval('refreshStatus()');
    window.__TAURI_INTERNALS__.invoke = origInvokeForPicker;
    delete responses['/api/tabs/local'];
    delete responses['/api/local/roots'];

    // 4. RDP opens in SSHBoss without dispatching an external viewer.
    check('Remote desktop selectors expose only the remaining desktop protocols',
      !doc.querySelector('#remoteDesktopKind option[value="x11"]') &&
      !doc.querySelector('#siteProtocol option[value="x11"]') &&
      !doc.querySelector('#siteDesktopSettings .desktop-opt-x11'));
    const launchCount = calls.filter(c => c.path === '/api/desktop/launch').length;
    window.openRemoteDesktop(1);
    await wait(40);
    doc.getElementById('remoteDesktopKind').value = 'rdp';
    window.remoteDesktopKindChanged();
    await window.launchRemoteDesktop();
    check('RDP opens its own credential dialog without invoking an external launcher',
      doc.getElementById('rdpViewerModal').classList.contains('open') &&
      calls.filter(c => c.path === '/api/desktop/launch').length === launchCount);
    window.closeBuiltinRdp();

    // 5. Commander Mark menu: select/unselect by mask & compareDirectories.
    const prevPrompt = window.prompt;
    const previousPaneFilter = responses['/api/pane/filter'];
    responses['/api/pane/filter'] = { success: true, matches: [true, false, false] };
    window.eval(`
      state.focusPane = 'local';
      state.local.entries = [
        { name: 'app.log', size: 120, mtime: 200, is_dir: false, permissions: '-rw-r--r--' },
        { name: 'debug.log', size: 80, mtime: 100, is_dir: false, permissions: '-rw-r--r--' },
        { name: 'same.txt', size: 50, mtime: 150, is_dir: false, permissions: '-rw-r--r--' }
      ];
      state.remote.entries = [
        { name: 'app.log', size: 100, mtime: 150, is_dir: false, permissions: '-rw-r--r--' },
        { name: 'same.txt', size: 50, mtime: 150, is_dir: false, permissions: '-rw-r--r--' },
        { name: 'remote-only.conf', size: 30, mtime: 180, is_dir: false, permissions: '-rw-r--r--' }
      ];
      state.local.selection.clear();
      state.remote.selection.clear();
    `);
    window.prompt = () => '*.log|debug.log';
    await window.selectByMaskPrompt(true);
    check('selectByMaskPrompt honors include and |exclude wildcard masks',
      window.eval('state.local.selection.has("app.log") && !state.local.selection.has("debug.log") && !state.local.selection.has("same.txt")'));
    window.prompt = () => '*.log';
    await window.selectByMaskPrompt(false);
    check('selectByMaskPrompt(false) unselects matching entries',
      window.eval('state.local.selection.size === 0'));
    await window.compareDirectories();
    check('compareDirectories selects missing and newer entries on both panes',
      window.eval('state.local.selection.has("app.log") && state.local.selection.has("debug.log") && !state.local.selection.has("same.txt")') &&
      window.eval('state.remote.selection.has("remote-only.conf") && !state.remote.selection.has("same.txt") && !state.remote.selection.has("app.log")'));
    window.prompt = prevPrompt;
    if (previousPaneFilter === undefined) delete responses['/api/pane/filter'];
    else responses['/api/pane/filter'] = previousPaneFilter;

    // 6. Unreadable stored secret warning in Site Manager & session import directory preview.
    const brokenSite = {
      name: 'broken-vault-site',
      protocol: 'sftp',
      host: 'vault.example.test',
      port: 22,
      username: 'ops',
      has_password: true,
      has_unreadable_credential: true
    };
    window.eval(`state.sessions = [${JSON.stringify(brokenSite)}]; renderSites();`);
    window.fillSiteForm(brokenSite);
    check('Site Manager marks unreadable stored secrets in site list and password placeholder',
      doc.getElementById('siteList').textContent.includes('⚠') &&
      doc.getElementById('sitePass').placeholder.includes('unreadable'));

    window.renderImportSource({
      exists: true,
      path: '/home/ops/.config/filezilla/sitemanager.xml',
      entries: [{
        name: 'prod-web',
        protocol: 'sftp',
        host: 'web.example.test',
        port: 22,
        username: 'deploy',
        remote_dir: '/srv/www',
        local_dir: '/home/ops/www'
      }],
      skipped: []
    });
    check('renderImportSource displays imported remote_dir and local_dir paths',
      doc.getElementById('importList').textContent.includes('/srv/www') &&
      doc.getElementById('importList').textContent.includes('(/home/ops/www)'));

    // --- Batch 2 feature completion tests ---
    // 1. Sortable file table columns + hidden files toggle + quick filter.
    window.eval(`
      state.showHidden = true;
      state.local.sortKey = null;
      state.local.sortDir = 'asc';
      state.local.filter = '';
      state.local.entries = [
        { name: '.env', is_dir: false, size: 120, mtime: 100, permissions: 'rw-------' },
        { name: 'zeta.rs', is_dir: false, size: 900, mtime: 300, permissions: 'rw-r--r--' },
        { name: 'alpha.txt', is_dir: false, size: 200, mtime: 500, permissions: 'rwxr-xr-x' },
        { name: 'docs', is_dir: true, size: 0, mtime: 50, permissions: 'rwxr-xr-x' }
      ];
      state.local.selection.clear();
      state.local.selection.add('.env');
      renderPane('local');
    `);
    const sizeHeader = doc.querySelector('#localPane thead th[data-sort-col="size"]');
    sizeHeader.click();
    const localSizeAscNames = Array.from(doc.querySelectorAll('#localFileList tr')).map(r => r.dataset.name);
    check('Clicking Size header sorts directories first then files ascending with aria-sort',
      JSON.stringify(localSizeAscNames) === JSON.stringify(['docs', '.env', 'alpha.txt', 'zeta.rs']) &&
      sizeHeader.getAttribute('aria-sort') === 'ascending' &&
      sizeHeader.dataset.sortIndicator === '▲');
    sizeHeader.click();
    const localSizeDescNames = Array.from(doc.querySelectorAll('#localFileList tr')).map(r => r.dataset.name);
    check('Clicking Size header again flips sort descending while keeping directories first',
      JSON.stringify(localSizeDescNames) === JSON.stringify(['docs', 'zeta.rs', 'alpha.txt', '.env']) &&
      sizeHeader.getAttribute('aria-sort') === 'descending' &&
      sizeHeader.dataset.sortIndicator === '▼');
    const enterSort = new window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    sizeHeader.dispatchEvent(enterSort);
    check('Enter on a sortable header sorts and prevents its default action',
      enterSort.defaultPrevented && sizeHeader.getAttribute('aria-sort') === 'ascending');
    const spaceSort = new window.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
    sizeHeader.dispatchEvent(spaceSort);
    check('Space on a sortable header sorts and prevents scrolling',
      spaceSort.defaultPrevented && sizeHeader.getAttribute('aria-sort') === 'descending');

    window.toggleHiddenFiles();
    const afterHideNames = Array.from(doc.querySelectorAll('#localFileList tr')).map(r => r.dataset.name);
    check('toggleHiddenFiles hides dotfiles, updates toolbar toggle, and prunes hidden selection',
      !afterHideNames.includes('.env') &&
      doc.getElementById('hiddenFilesToolbarBtn').getAttribute('aria-pressed') === 'false' &&
      !window.eval('state.local.selection.has(".env")'));
    window.toggleHiddenFiles();

    const localFilterInput = doc.getElementById('localFilterInput');
    localFilterInput.value = '*.rs';
    responses['/api/pane/filter'] = { success: true, matches: [false, true, false, true] };
    localFilterInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    await window.setPaneFilter('local', '*.rs');
    const filteredWildcard = Array.from(doc.querySelectorAll('#localFileList tr')).map(r => r.dataset.name);
    check('typed input events set the local pane wildcard filter',
      JSON.stringify(filteredWildcard) === JSON.stringify(['docs', 'zeta.rs']));
    localFilterInput.value = '';
    localFilterInput.dispatchEvent(new window.Event('input', { bubbles: true }));
    if (previousPaneFilter === undefined) delete responses['/api/pane/filter'];
    else responses['/api/pane/filter'] = previousPaneFilter;
    window.eval('state.local.sortKey = null; state.local.sortDir = "asc"; renderPane("local");');

    // 2. Right-click file pane context menu.
    const alphaRow = doc.querySelector('#localFileList tr[data-name="alpha.txt"]');
    const ctxEvt = new window.MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 80, clientY: 90 });
    alphaRow.dispatchEvent(ctxEvt);
    check('Right-clicking a file row selects it and opens #paneContextMenu with enabled file actions',
      !doc.getElementById('paneContextMenu').hidden &&
      window.eval('state.local.selection.has("alpha.txt")') &&
      !doc.getElementById('paneCtxEditBtn').disabled &&
      !doc.getElementById('paneCtxCopyPathBtn').disabled);
    doc.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    check('Pressing Escape closes #paneContextMenu',
      doc.getElementById('paneContextMenu').hidden);

    // 3. Site Manager Remote Desktop options + Session color & notes + RDP connect opens launcher.
    responses['/api/sessions/save'] = { success: true };
    responses['/api/sessions'] = {
      success: true,
      sessions: [{
        name: 'corp-rdp',
        protocol: 'rdp',
        host: 'win.example.test',
        port: 3389,
        username: 'alice',
        color: '#3b82f6',
        note: 'Primary Windows jump host',
        rdp_domain: 'CORP',
        rdp_security: 'nla',
        rdp_color_depth: '32',
        rdp_width: '1920',
        rdp_height: '1080',
        rdp_fullscreen: '1',
        has_password: true
      }]
    };
    window.newSite();
    doc.getElementById('siteName').value = 'corp-rdp';
    doc.getElementById('siteProtocol').value = 'rdp';
    window.siteProtocolChanged();
    check('Selecting RDP in Site Manager reveals #siteDesktopSettings and RDP-specific controls',
      doc.getElementById('siteDesktopSettings').style.display !== 'none' &&
      doc.querySelector('#siteDesktopSettings .desktop-opt-rdp').style.display !== 'none');
    doc.getElementById('siteHost').value = 'win.example.test';
    doc.getElementById('siteColor').value = '#3b82f6';
    doc.getElementById('siteNote').value = 'Primary Windows jump host';
    doc.getElementById('siteRdpDomain').value = 'CORP';
    doc.getElementById('siteRdpSecurity').value = 'nla';
    doc.getElementById('siteRdpColorDepth').value = '32';
    doc.getElementById('siteRdpWidth').value = '1920';
    doc.getElementById('siteRdpHeight').value = '1080';
    doc.getElementById('siteRdpFullscreen').checked = true;
    await window.saveSite();
    const savedRdpCall = calls.filter(c => c.path === '/api/sessions/save').pop();
    const savedRdpBody = savedRdpCall ? JSON.parse(savedRdpCall.options.body) : {};
    check('Saving an RDP site persists DesktopOptions, color swatch, and session note',
      savedRdpBody.session &&
      savedRdpBody.session.color === '#3b82f6' &&
      savedRdpBody.session.note === 'Primary Windows jump host' &&
      savedRdpBody.session.rdp_domain === 'CORP' &&
      savedRdpBody.session.rdp_security === 'nla' &&
      savedRdpBody.session.rdp_color_depth === '32' &&
      savedRdpBody.session.rdp_width === '1920' &&
      savedRdpBody.session.rdp_fullscreen === true &&
      !!doc.querySelector('#siteList .site-color-swatch'));

    const prevOpenResp = responses['/api/tabs/open'];
    const prevStatusResp = responses['/api/status'];
    responses['/api/tabs/open'] = {
      success: true,
      tab: { id: 9, name: 'corp-rdp', connected: true, protocol: 'rdp', session: { protocol: 'rdp', host: 'win.example.test', port: 3389, color: '#3b82f6' } }
    };
    responses['/api/status'] = Object.assign({}, prevStatusResp, {
      active_tab: 9,
      tabs: [{ id: 9, name: 'corp-rdp', connected: true, protocol: 'rdp', site: 'corp-rdp', session: { protocol: 'rdp', host: 'win.example.test', port: 3389, color: '#3b82f6' }, local_dir: '/tmp/slowlocal', remote_dir: '/' }]
    });
    doc.getElementById('siteRemember').checked = false;
    doc.getElementById('sitePass').value = '';
    await window.connectFromSiteManager();
    const rdpOpenCall = calls.filter(c => c.path === '/api/tabs/open').pop();
    const rdpOpenBody = rdpOpenCall ? JSON.parse(rdpOpenCall.options.body) : {};
    check('Connecting an RDP site sends clear_password when Remember is unticked, colors the tab, and opens #remoteDesktopModal',
      rdpOpenBody.session && rdpOpenBody.session.clear_password === true &&
      doc.getElementById('remoteDesktopModal').classList.contains('open') &&
      doc.getElementById('remoteDesktopKind').value === 'rdp' &&
      doc.getElementById('remoteDesktopHost').value === 'win.example.test' &&
      doc.querySelector('#tabStrip .session-tab').dataset.color === '#3b82f6');
    window.closeModal('remoteDesktopModal');
    responses['/api/tabs/open'] = prevOpenResp;
    responses['/api/status'] = prevStatusResp;
    await window.refreshStatus();

    // 4. Built-in CLI command console history, Tab completion, and clear.
    responses['/api/command/exec'] = { success: true, stdout: 'ok\n', stderr: '', exit_code: 0 };
    const cliInput = doc.getElementById('cliInput');
    cliInput.value = 'pwd';
    await window.execCliCommand();
    cliInput.value = 'stat alpha.txt';
    await window.execCliCommand();
    const pressCliKey = (key: string) => cliInput.dispatchEvent(new window.KeyboardEvent('keydown', {
      key, bubbles: true, cancelable: true
    }));
    cliInput.value = 'draft';
    pressCliKey('ArrowUp');
    const up1 = cliInput.value;
    pressCliKey('ArrowUp');
    const up2 = cliInput.value;
    pressCliKey('ArrowDown');
    pressCliKey('ArrowDown');
    const restoredDraft = cliInput.value;
    cliInput.value = 'syn';
    pressCliKey('Tab');
    const tabCompleted = cliInput.value;
    cliInput.value = 'clear';
    await window.execCliCommand();
    check('CLI console supports ArrowUp/ArrowDown history with draft preservation, Tab completion, and clear',
      up1 === 'stat alpha.txt' &&
      up2 === 'pwd' &&
      restoredDraft === 'draft' &&
      tabCompleted === 'synchronize ' &&
      doc.getElementById('cliOutput').textContent === '');

    // --- Batch 3 feature completion tests ---
    // 1. Transfer Presets: auto-matched banner, string preserve_time/permissions/eol/rules round-trip, and fill-from-tab.
    responses['/api/presets'] = {
      success: true,
      matched: { name: 'ProdWeb' },
      presets: [{
        name: 'ProdWeb',
        description: 'transfer=ascii preservetime=all permissions=644 for host=*.prod.example.com',
        transfer: 'ascii',
        preserve_time: 'all',
        newer_only: true,
        speed: 512,
        resumesupport: '256',
        permissions: '644',
        eol: 'crlf',
        mask: '*.html;*.css',
        host: '*.prod.example.com',
        username: 'deploy',
        remote_dir: '/var/www/*',
        local_dir: '/srv/releases/*'
      }]
    };
    responses['/api/presets/save'] = { success: true, preset: { name: 'ProdWeb' } };
    window.openTransferSettings();
    await window.loadTransferPresets();
    check('loadTransferPresets renders auto-matched preset banner for current tab',
      doc.getElementById('transferPresetMatchedHint').style.display === 'flex' &&
      doc.getElementById('transferPresetMatchedHint').textContent.includes('ProdWeb'));
    const presetSelect = doc.getElementById('transferPresetSelect');
    presetSelect.value = 'off';
    window.selectTransferPreset();
    check('manual preset opt-out sends off to the backend', window.transferOptions().preset === 'off');
    await window.loadTransferPresets();
    check('manual preset opt-out survives reloading presets', presetSelect.value === 'off');
    const offPreferences = window.settingsToPreferences(window.preferencesToSettings({preset: 'off'}));
    check('manual preset opt-out persists through preferences', offPreferences.preset === 'off');
    presetSelect.value = '';
    window.selectTransferPreset();
    check('automatic preset selection leaves matching enabled', !('preset' in window.transferOptions()));
    window.eval("transferSettings.preset = 'deleted-preset'");
    window.openTransferSettings();
    await window.loadTransferPresets();
    check('unavailable saved preset is not silently changed to automatic',
      presetSelect.value === 'deleted-preset' && presetSelect.selectedOptions[0].textContent.includes('deleted-preset'));
    presetSelect.value = '';
    window.selectTransferPreset();
    window.applyMatchedTransferPreset();
    check('applyMatchedTransferPreset populates permissions, octal mode, EOL, preserve_time=all, and auto-selection rules',
      doc.getElementById('transferPresetSelect').value === 'ProdWeb' &&
      doc.getElementById('transferPreserveTime').checked === true &&
      doc.getElementById('transferPresetPermissions').value === 'mode' &&
      doc.getElementById('transferPresetModeOctal').value === '644' &&
      doc.getElementById('transferPresetEol').value === 'crlf' &&
      doc.getElementById('transferPresetHost').value === '*.prod.example.com' &&
      doc.getElementById('transferPresetUser').value === 'deploy' &&
      doc.getElementById('transferPresetRemoteDir').value === '/var/www/*' &&
      doc.getElementById('transferPresetLocalDir').value === '/srv/releases/*' &&
      doc.getElementById('transferPresetSummary').textContent.includes('permissions=644'));
    await window.saveCurrentTransferPreset();
    const fullPresetSaveBody = JSON.parse(calls.filter(c => c.path === '/api/presets/save').pop()!.options.body);
    check('saveCurrentTransferPreset preserves permissions, eol, preserve_time=all, and auto-selection rules without data loss',
      fullPresetSaveBody.name === 'ProdWeb' &&
      fullPresetSaveBody.preserve_time === 'all' &&
      fullPresetSaveBody.permissions === '644' &&
      fullPresetSaveBody.eol === 'crlf' &&
      fullPresetSaveBody.host === '*.prod.example.com' &&
      fullPresetSaveBody.username === 'deploy' &&
      fullPresetSaveBody.remote_dir === '/var/www/*' &&
      fullPresetSaveBody.local_dir === '/srv/releases/*');
    doc.getElementById('transferPresetHost').value = '';
    doc.getElementById('transferPresetLocalDir').value = '';
    window.fillPresetRulesFromActiveTab();
    check('fillPresetRulesFromActiveTab populates host and local/remote paths from the active tab',
      doc.getElementById('transferPresetHost').value === 'srv.example.test' &&
      Boolean(doc.getElementById('transferPresetLocalDir').value));
    await window.resetTransferSettings();
    window.closeModal('transferModal');
    delete responses['/api/presets'];
    delete responses['/api/presets/save'];

    // 2. S3 Object Versions: side-by-side target_name download + overwrite confirmation prompt on 409 conflicts.
    responses['/api/s3/version-download'] = { success: true, task_id: 301 };
    await window.downloadS3VersionCopy('reports/monthly.csv', 'v12345');
    const s3CopyBody = JSON.parse(calls.filter(c => c.path === '/api/s3/version-download').pop()!.options.body);
    check('downloadS3VersionCopy suggests a versioned leaf filename and posts target_name',
      s3CopyBody.target_name === 'monthly.v-v12345.csv' &&
      doc.getElementById('s3VersionsTargetName').value === 'monthly.v-v12345.csv');
    doc.getElementById('s3VersionsTargetName').value = '';
    const prevConfirm = window.confirm;
    let s3DownloadAttempts = 0;
    const origInvokeS3 = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/s3/version-download') {
        s3DownloadAttempts++;
        const body = args.envelope.body || {};
        calls.push({ path: '/api/s3/version-download', options: { method: 'POST', body: JSON.stringify(body) } });
        if (body.overwrite !== 'overwrite') {
          return { status: 409, payload: { success: false, error: 'Destination exists', conflicts: ['monthly.csv'] } };
        }
        return { status: 200, payload: { success: true, task_id: 302 } };
      }
      return origInvokeS3(cmd, args);
    };
    window.confirm = () => false;
    await window.downloadS3Version('monthly.csv', 'v12345');
    check('downloadS3Version aborts overwrite when user declines overwrite confirmation',
      s3DownloadAttempts === 1);
    s3DownloadAttempts = 0;
    let confirmPromptText = '';
    window.confirm = (msg) => { confirmPromptText = String(msg || ''); return true; };
    await window.downloadS3Version('monthly.csv', 'v12345');
    check('downloadS3Version prompts with conflict filename and retries with overwrite when confirmed',
      s3DownloadAttempts === 2 && confirmPromptText.includes('monthly.csv'));
    window.confirm = prevConfirm;
    window.__TAURI_INTERNALS__.invoke = origInvokeS3;
    delete responses['/api/s3/version-download'];

    // 3. Session Import File Picker: content-based scan + import + omitted external key notice.
    const origInvokeImport = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: InvokeArgs) => {
      if (cmd === 'sshboss_invoke' && args && args.envelope && args.envelope.path === '/api/sessions/import' && args.envelope.method === 'POST') {
        const body = args.envelope.body || {};
        calls.push({ path: '/api/sessions/import', options: { method: 'POST', body: JSON.stringify(body) } });
        if (body.scan_only) {
          return {
            status: 200,
            payload: {
              success: true,
              sources: [{
                source: body.source,
                path: body.file_name,
                exists: true,
                fingerprint: 'fp-picked-xml',
                entries: [{
                  name: 'fz-mobile',
                  protocol: 'sftp',
                  host: 'fz.example.test',
                  port: 22,
                  username: 'alice',
                  has_external_key: true,
                  has_external_jump_key: true,
                  needs_jump_hostkeys: true
                }],
                skipped: []
              }]
            }
          };
        }
        return {
          status: 200,
          payload: {
            success: true,
            path: body.file_name,
            imported: ['fz-mobile'],
            skipped: [],
            omitted_keys: ['fz-mobile']
          }
        };
      }
      return origInvokeImport(cmd, args);
    };
    doc.getElementById('importSource').value = 'openssh';
    await window.handleImportFilePicked({
      target: {
        value: 'sitemanager.xml',
        files: [{
          name: 'sitemanager.xml',
          size: 180,
          text: async () => '<FileZilla3><Servers></Servers></FileZilla3>'
        }]
      }
    });
    check('Picking an XML file in #importSessionsModal auto-selects FileZilla, scans content, and flags external keys',
      doc.getElementById('importSource').value === 'filezilla' &&
      doc.getElementById('importPath').value === 'sitemanager.xml' &&
      doc.getElementById('importList').textContent.includes('fz-mobile') &&
      doc.getElementById('importList').textContent.includes('external key omitted'));
    check('Import preview warns that preceding jump keys must be verified',
      doc.getElementById('importList').textContent.includes('Verify preceding jump host keys in Site Manager before connecting'));
    check('Uploaded configs warn when preceding jump key paths cannot be imported',
      doc.getElementById('importList').textContent.includes('Cannot import uploaded preceding-jump key paths; use a local config or configure manually'));
    await window.runSessionImport();
    const pickedImportPost = JSON.parse(calls.filter(c => c.path === '/api/sessions/import').pop()!.options.body);
    check('runSessionImport posts picked file content + fingerprint and surfaces omitted external key notice',
      pickedImportPost.file_name === 'sitemanager.xml' &&
      pickedImportPost.fingerprint === 'fp-picked-xml' &&
      typeof pickedImportPost.content === 'string' &&
      doc.getElementById('importStatus').textContent.includes('fz-mobile'));

    const regAscii = 'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Edge]\r\n"HostName"="edge.example.test"\r\n';
    const regUtf16 = new Uint8Array(2 + regAscii.length * 2);
    regUtf16[0] = 0xff;
    regUtf16[1] = 0xfe;
    for (let i = 0; i < regAscii.length; i++) {
      const code = regAscii.charCodeAt(i);
      regUtf16[2 + i * 2] = code & 0xff;
      regUtf16[2 + i * 2 + 1] = (code >> 8) & 0xff;
    }
    await window.handleImportFilePicked({
      target: {
        value: 'putty.reg',
        files: [{
          name: 'putty.reg',
          size: regUtf16.byteLength,
          arrayBuffer: async () => regUtf16.buffer
        }]
      }
    });
    const pickedPuttyScan = JSON.parse(calls.filter(c => c.path === '/api/sessions/import').pop()!.options.body);
    check('Picking a UTF-16LE PuTTY .reg file decodes BOM text and auto-selects PuTTY source',
      doc.getElementById('importSource').value === 'putty' &&
      pickedPuttyScan.source === 'putty' &&
      pickedPuttyScan.content.includes('SimonTatham\\PuTTY\\Sessions\\Edge'));

    await window.handleImportFilePicked({
      target: {
        value: 'rclone.conf',
        files: [{
          name: 'rclone.conf',
          size: 64,
          text: async () => '[prod]\ntype = sftp\nhost = sftp.example.test\n'
        }]
      }
    });
    const pickedRcloneScan = JSON.parse(calls.filter(c => c.path === '/api/sessions/import').pop()!.options.body);
    check('Picking an rclone.conf file auto-selects rclone source',
      doc.getElementById('importSource').value === 'rclone' &&
      pickedRcloneScan.source === 'rclone');

    await window.handleImportFilePicked({
      target: {
        value: 'sessions.ini',
        files: [{
          name: 'sessions.ini',
          size: 96,
          text: async () => '[Sessions\\Prod%20SFTP]\nHostName=sftp.example.test\nUserName=deploy\n'
        }]
      }
    });
    const pickedIniScan = JSON.parse(calls.filter(c => c.path === '/api/sessions/import').pop()!.options.body);
    check('Picking a sessions.ini file auto-selects INI session export source',
      doc.getElementById('importSource').value === 'ini' &&
      pickedIniScan.source === 'ini');
    window.__TAURI_INTERNALS__.invoke = origInvokeImport;

    // 4. Transfer Queue full reordering controls (Top, Up, Down, Bottom).
    const prevTransfers = responses['/api/transfers'];
    responses['/api/transfers'] = {
      paused: false,
      transfers: [
        { id: 41, direction: 'download', source: '/a', destination: '/b', status: 'Running', percent: 50, bytes_done: 50, bytes_total: 100 },
        { id: 42, direction: 'download', source: '/c', destination: '/d', status: 'Queued', percent: 0 },
        { id: 43, direction: 'upload', source: '/e', destination: '/f', status: 'Queued', percent: 0 }
      ]
    };
    await window.refreshQueue();
    const queueRows = doc.querySelectorAll('#queueList tr');
    const firstQueuedBtns = Array.from(queueRows[1].querySelectorAll('button'));
    const lastQueuedBtns = Array.from(queueRows[2].querySelectorAll('button'));
    check('Queued tasks expose Top/Up/Down/Bottom controls with boundary buttons disabled appropriately',
      firstQueuedBtns.some(b => b.textContent === 'Top' && b.disabled) &&
      firstQueuedBtns.some(b => b.textContent === 'Up' && b.disabled) &&
      firstQueuedBtns.some(b => b.textContent === 'Down' && !b.disabled) &&
      firstQueuedBtns.some(b => b.textContent === 'Bottom' && !b.disabled) &&
      lastQueuedBtns.some(b => b.textContent === 'Up' && !b.disabled) &&
      lastQueuedBtns.some(b => b.textContent === 'Down' && b.disabled));
    await window.prioritizeTask(42, 'down');
    const downCall = JSON.parse(calls.filter(c => c.path === '/api/queue/priority').pop()!.options.body);
    check('prioritizeTask supports down/up/bottom queue ordering',
      downCall.task_id === 42 && downCall.position === 'down');
    responses['/api/transfers'] = prevTransfers;
    await window.refreshQueue();

    // 5. Synchronize criteria parity + 6. Search result direct Go/View/Edit buttons.
    const syncCriteriaValues = Array.from(doc.getElementById('syncCriteria').options).map(o => o.value);
    check('#syncCriteria includes size,checksum and time,size,checksum options',
      syncCriteriaValues.includes('size,checksum') &&
      syncCriteriaValues.includes('time,size,checksum'));

    responses['/api/remote/search'] = {
      success: true,
      matches: [
        { name: 'notes.txt', path: '/tmp/slowremote/notes.txt', is_dir: false, size: 42, line: 3, snippet: 'hello' },
        { name: 'subdir', path: '/tmp/slowremote/subdir', is_dir: true, size: 0 }
      ]
    };
    responses['/api/remote/edit'] = {
      success: true,
      path: '/tmp/slowremote/notes.txt',
      content: 'hello\n',
      info: { size: 6, mtime: 1791875271, mtime_ns: '1791875271', encoding: 'UTF-8', eol: 'lf', bom: false }
    };
    doc.getElementById('searchTarget').value = 'remote';
    doc.getElementById('searchContents').checked = false;
    window.toggleSearchContents();
    await window.runSearch();
    const searchRows = doc.querySelectorAll('#searchResults .plan-item');
    const fileMatchBtns = Array.from(searchRows[0].querySelectorAll('.search-match-actions button')).map(b => b.textContent);
    const dirMatchBtns = Array.from(searchRows[1].querySelectorAll('.search-match-actions button')).map(b => b.textContent);
    check('Search results render Go/View/Edit buttons for files and Go for directories',
      JSON.stringify(fileMatchBtns) === JSON.stringify(['Go', 'View', 'Edit']) &&
      JSON.stringify(dirMatchBtns) === JSON.stringify(['Go']));
    searchRows[0].querySelectorAll('.search-match-actions button')[2].click();
    await new Promise(resolve => setTimeout(resolve, 60));
    check('Clicking Edit on a search result opens #editorModal in editable mode',
      doc.getElementById('editorModal').classList.contains('open') &&
      doc.getElementById('editorSaveBtn').style.display !== 'none');
    window.closeEditor();

  }
};

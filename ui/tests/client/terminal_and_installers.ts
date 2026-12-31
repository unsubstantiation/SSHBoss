import type { HostPlatform, TerminalWindow } from '#core';
import type { ClientHarness, InvokeArgs, JsonBody } from './harness.ts';
import { fakeContext } from '../support/page.ts';

export default async function runSuite(ctx: ClientHarness) {
  const {
    themeCss,
    responses,
    calls,
    mockState, window,
    check, text, lastLogLine,
    doc,
  } = ctx;
  // ---- Embedded remote terminal -----------------------------------------
  /* Android uses an in-page terminal. What the page is answerable for is
   * the transplant: the modal is on screen before the
   * renderer measures its font (a terminal measured inside a display:none box
   * has no cell at all), the frames the model produces are painted, and a
   * backend that refuses to answer ends the session instead of leaving a black
   * box that never changes.
   *
   * The renderer is driven here by a recording stand-in, because a canvas in
   * jsdom draws nothing; the real one is covered by the bundle's own suite. */
  {
    const painted: string[] = [];
    let openedVisible = null;
    const frames = [];
    let lastWindow!: { selectAll(): void };
    window.SSHBossCore.terminalWindow = function (options) {
      /* The real window attaches a keyboard to the canvas when the host asks
       * for one; a stand-in without it would let the page ship a terminal
       * nobody can type into and still pass. */
      let keyboard: { element: HTMLTextAreaElement } | null = null;
      /* Typed text goes to the shell the way the real terminal sends it: a
       * base64 body on `/api/terminal/input`. */
      const send = (data: string) => {
        painted.push(data);
        void window.SSHBossTransport.request('POST', '/api/terminal/input', {
          terminal: options.terminal,
          data: window.btoa(unescape(encodeURIComponent(data))),
          cols: 80,
          rows: 24
        });
      };
      if (options.keyboard) {
        const field = doc.createElement('textarea');
        field.setAttribute('aria-label', 'Terminal input');
        field.addEventListener('input', () => {
          const text = field.value;
          field.value = '';
          if (text) send(text);
        });
        options.container.appendChild(field);
        keyboard = { element: field };
      }
      /* The real window exposes the open selection and can copy it from the
       * model; the page's copy bar is driven by both. */
      let selection: TerminalWindow['selection'] = null;
      let currentFontSize = typeof options.fontSize === 'number' ? options.fontSize : 11;
      painted.push('initialSize:' + currentFontSize);
      const standIn = {
        get selection() { return selection; },
        copyAllText: async () => 'all terminal text',
        changeTextSize: (delta: number) => {
          currentFontSize = Math.max(8, Math.min(32, currentFontSize + delta));
          painted.push('size:' + delta + '->' + currentFontSize);
          return currentFontSize;
        },
        copySelection: async () => {
          if (!selection) return null;
          selection = null;
          options.onSelection && options.onSelection(false);
          return 'copied text';
        },
        clearSelection: async () => {
          selection = null;
          options.onSelection && options.onSelection(false);
        },
        start: async () => {
          const modal = options.container.closest('.modal-overlay');
          openedVisible = !!modal && modal.classList.contains('open');
          // The session asks the model for a frame, which is where the output
          // is: the bytes of /api/terminal/output are history, not a screen.
          // The page's own transport is the only door to the backend, so the
          // stand-in goes through it exactly as the real session does.
          try {
            const frame = await window.SSHBossTransport.request('GET',
              '/api/terminal/frame?terminal=' + encodeURIComponent(options.terminal!), {});
            if (!frame || !frame.success) {
              // An answer that is not a frame is the session ending: the page
              // has to say so, not leave a black box behind.
              options.onEnded && options.onEnded(frame && frame.error ? frame.error : null);
              return true;
            }
            if (frame.frame) {
              frames.push(frame.frame);
              painted.push(frame.frame.cells.map((cell: { text: number[] }) => String.fromCodePoint(...cell.text)).join('').trimEnd());
              if (frame.frame.title) options.onTitle && options.onTitle(frame.frame.title);
            }
            if (frame && frame.alive === false) {
              options.onEnded && options.onEnded(frame.error || null);
            }
          } catch (error) {
            options.onEnded && options.onEnded(String(error));
          }
          return true;
        },
        write: (data: string) => send(data),
        // A long press in the real terminal opens a selection; the harness opens
        // one on demand so the page's copy bar can be checked.
        selectAll: () => {
          selection = { start: { row: 0, column: 0 }, end: { row: 0, column: 10 } };
          options.onSelection && options.onSelection(true);
        },
        stop: () => { keyboard = null; },
        /* Closing a terminal closes its shell: the real window sends
         * `/api/terminal/close` and then stops. A stand-in without `close`
         * would let the page leak a remote PTY on every close and still pass,
         * which is exactly what it did. */
        close: async () => {
          keyboard = null;
          await window.SSHBossTransport.request('POST', '/api/terminal/close',
            { terminal: options.terminal });
        },
        paste: () => {},
        handleKey: () => false,
        input: () => keyboard
      };
      lastWindow = standIn;
      return standIn as unknown as TerminalWindow;
    };
    /* A frame as the model produces it: the shell's own line on the first row
     * of a 4-column screen, and a title. */
    const frameOf = (text: string, title?: string) => ({
      columns: 24, lines: 3,
      cells: Array.from({ length: 72 }, (_, index) => ({
        text: index < text.length ? [text.codePointAt(index)] : [32],
        fg: { named: 256, indexed: -1, rgb: null },
        bg: { named: 257, indexed: -1, rgb: null },
        attrs: 0
      })),
      cursor: { column: text.length, line: 0, shape: 'block' },
      display_offset: 0, total_lines: 3, title: title || null,
      modes: { alternate_screen: false, app_cursor: false, bracketed_paste: false, mouse_reporting: false, show_cursor: true }
    });
    responses['/api/terminal/frame'] = {
      success: true, dirty: true, alive: true, error: null,
      frame: frameOf('user@host:~$ ls', 'web-1 — Terminal') };

    /* The bundle's exports are getter-only, so the platform cannot be
     * stubbed by assignment; wrapping the whole namespace in a Proxy is the
     * only door from the outside, and it is scoped to this block. */
    const realCore = window.SSHBossCore;
    const asPlatform = (platform: HostPlatform) => new Proxy(realCore, {
      get(target, key) {
        if (key === 'hostCapabilities') {
          return () => target.hostCapabilities(window.__testHostCapabilities(platform));
        }
        const value = Reflect.get(target, key);
        return typeof value === 'function' ? value.bind(target) : value;
      }
    });
    // X2Go uses a desktop terminal window; fake the OS window bridge while
    // testing that installation scripts reach the selected remote shell.
    const internals = window.__TAURI_INTERNALS__;
    const originalInvoke = internals.invoke;
    internals.invoke = async (command: string, args: InvokeArgs) => command === 'sshboss_open_terminal_window'
      ? { label: 'terminal-installer' } : originalInvoke(command, args);
    // A missing X2Go server is offered for installation on the selected
    // authenticated host, never run until the user presses Install.
    responses['/api/desktop/check'] = { success: true, available: false, checked: true,
      via_ssh: true, can_install: true, desktop_checked: true, desktop: 'MATE',
      reason: 'x2goserver not found on 127.0.0.1',
      install_script: '#!/bin/bash\necho install-x2go\n',
      xfce_install_script: '#!/bin/bash\necho install-xfce\n' };
    responses['/api/terminal/input'] = { success: true };
    const desktopTestStatus = responses['/api/status'];
    responses['/api/status'] = { ...desktopTestStatus, tabs: [{
      id: 1, name: 'X2Go server', connected: true,
      session: { protocol: 'x2go', host: '127.0.0.1', port: 2222, username: 'user' },
      local_dir: '/tmp/slowlocal', remote_dir: '/'
    }], active_tab: 1 };
    await window.refreshStatus();
    window.openRemoteDesktop(1);
    await new Promise(resolve => setTimeout(resolve, 50));
    const directCheck = calls.filter(call => call.path === '/api/desktop/check').pop();
    const directBody = directCheck && JSON.parse(directCheck.options.body);
    check('an X2Go tab automatically checks its actual SSH port',
      directBody && directBody.kind === 'x2go' && directBody.tab === 1 && directBody.port === 2222 &&
      !doc.getElementById('remoteDesktopInstallBtn').disabled);
    window.closeModal('remoteDesktopModal');
    responses['/api/status'] = desktopTestStatus;
    await window.refreshStatus();
    window.openRemoteDesktop();
    const remoteDesktopKind = doc.getElementById('remoteDesktopKind');
    remoteDesktopKind.value = 'x2go';
    remoteDesktopKind.dispatchEvent(new window.Event('change', { bubbles: true }));
    await new Promise(resolve => setTimeout(resolve, 50));
    check('missing X2Go offers an explicit installation on the selected server',
      doc.getElementById('remoteDesktopPrompt').style.display === 'block' &&
      !doc.getElementById('remoteDesktopInstallBtn').disabled &&
      doc.getElementById('remoteDesktopXfceChoice').hidden);
    check('the X2Go installer is expanded and shown before installation',
      doc.getElementById('remoteDesktopScriptDetails').open &&
      doc.getElementById('remoteDesktopScript').textContent === responses['/api/desktop/check'].install_script);
    const inputBeforeInstall = calls.filter(call => call.path === '/api/terminal/input').length;
    doc.getElementById('remoteDesktopScriptDetails').open = false;
    await window.installRemoteDesktop();
    check('a collapsed installer preview is reopened without starting the installer',
      doc.getElementById('remoteDesktopScriptDetails').open &&
      calls.filter(call => call.path === '/api/terminal/input').length === inputBeforeInstall);
    await window.installRemoteDesktop();
    const installInput = calls.filter(call => call.path === '/api/terminal/input').pop();
    const installBody = installInput && JSON.parse(installInput.options.body);
    const installCommand = installBody && Buffer.from(installBody.data, 'base64').toString();
    check('X2Go install opens a terminal and sends the reviewed script after approval',
      calls.filter(call => call.path === '/api/terminal/input').length === inputBeforeInstall + 1 &&
      installCommand && installCommand.includes('base64 -d | bash') &&
      Buffer.from(installCommand.match(/'([^']+)'/)[1], 'base64').toString().includes('install-x2go'));
    check('an existing MATE desktop does not install XFCE',
      installCommand && !installCommand.includes(' && ') &&
      doc.getElementById('remoteDesktopXfceChoice').hidden);
    window.closeTerminal();
    // Neither X2Go nor a known desktop: the extra XFCE install is opt-in.
    responses['/api/desktop/check'].desktop = null;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    check('no detected desktop offers XFCE unchecked',
      !doc.getElementById('remoteDesktopXfceChoice').hidden &&
      !doc.getElementById('remoteDesktopXfce').checked &&
      !text('remoteDesktopScript').includes('install-xfce'));
    await window.installRemoteDesktop();
    let lastInput = calls.filter(call => call.path === '/api/terminal/input').pop()!;
    let command = Buffer.from(JSON.parse(lastInput.options.body).data, 'base64').toString();
    check('leaving XFCE unchecked installs only X2Go', !command.includes(' && '));
    window.closeTerminal();
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    const remoteDesktopXfce = doc.getElementById('remoteDesktopXfce');
    remoteDesktopXfce.checked = true;
    remoteDesktopXfce.dispatchEvent(new window.Event('change', { bubbles: true }));
    check('opting in includes the XFCE installer in the expanded preview',
      doc.getElementById('remoteDesktopScriptDetails').open &&
      doc.getElementById('remoteDesktopScript').textContent === responses['/api/desktop/check'].install_script + '\n\n' + responses['/api/desktop/check'].xfce_install_script);
    await window.installRemoteDesktop();
    lastInput = calls.filter(call => call.path === '/api/terminal/input').pop()!;
    command = Buffer.from(JSON.parse(lastInput.options.body).data, 'base64').toString();
    let scripts = Array.from(command.matchAll(/'([^']+)'/g), match => Buffer.from(match[1], 'base64').toString());
    check('XFCE is installed only after explicit opt-in',
      scripts.length === 2 && scripts[0].includes('install-x2go') && scripts[1].includes('install-xfce'));
    window.closeTerminal();
    // If the server is already installed, offer XFCE by itself.
    responses['/api/desktop/check'].available = true;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    check('an installed server without a known desktop offers only XFCE',
      doc.getElementById('remoteDesktopInstallBtn').textContent === 'Install XFCE' &&
      text('remoteDesktopScript').includes('install-xfce') && !text('remoteDesktopScript').includes('install-x2go'));
    await window.installRemoteDesktop();
    lastInput = calls.filter(call => call.path === '/api/terminal/input').pop()!;
    command = Buffer.from(JSON.parse(lastInput.options.body).data, 'base64').toString();
    scripts = Array.from(command.matchAll(/'([^']+)'/g), match => Buffer.from(match[1], 'base64').toString());
    check('the desktop-only action does not reinstall X2Go',
      scripts.length === 1 && scripts[0].includes('install-xfce'));
    window.closeTerminal();
    // A failed environment probe is unknown, not an invitation to install.
    responses['/api/desktop/check'].desktop_checked = false;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    check('an inconclusive desktop check does not offer XFCE installation',
      doc.getElementById('remoteDesktopInstallBtn').disabled && doc.getElementById('remoteDesktopXfceChoice').hidden);
    responses['/api/desktop/check'].available = false;
    responses['/api/desktop/check'].desktop_checked = true;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    const changedHost = doc.getElementById('remoteDesktopHost');
    changedHost.value = 'other.example';
    changedHost.dispatchEvent(new window.Event('input', { bubbles: true }));
    check('Remote Desktop host input events invalidate the previous install approval',
      doc.getElementById('remoteDesktopInstallBtn').disabled);
    const beforeStaleInstall = calls.filter(call => call.path === '/api/terminal/input').length;
    await window.installRemoteDesktop();
    check('a stale X2Go check cannot run an installer',
      calls.filter(call => call.path === '/api/terminal/input').length === beforeStaleInstall);
    window.closeModal('remoteDesktopModal');
    // Other remote desktop installers also show their script before use.
    const savedCheck = responses['/api/desktop/check'];
    responses['/api/desktop/check'] = { success: true, available: false, checked: true,
      via_ssh: true, can_install: true, reason: 'xrdp missing', install_script: '#!/bin/bash\necho install-xrdp\n' };
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'rdp';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    check('other desktop installers are expanded and visible before installation',
      doc.getElementById('remoteDesktopScriptDetails').open &&
      doc.getElementById('remoteDesktopScript').textContent === responses['/api/desktop/check'].install_script &&
      !doc.getElementById('remoteDesktopInstallBtn').disabled);
    responses['/api/desktop/check'].install_script = '';
    await window.checkRemoteDesktop();
    check('installation is unavailable when the script cannot be shown',
      doc.getElementById('remoteDesktopInstallBtn').disabled && !text('remoteDesktopScript'));
    window.closeModal('remoteDesktopModal');
    responses['/api/desktop/check'] = savedCheck;
    // A detected desktop can now open the experimental built-in viewer.
    responses['/api/desktop/check'].available = true;
    responses['/api/desktop/check'].desktop = 'MATE';
    responses['/api/x2go/open'] = { success: true, generation: '1' };
    responses['/api/x2go/input'] = { success: true };
    responses['/api/x2go/close'] = { success: true };
    const pngHeader = Buffer.from([137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,2,0,0,0,1]).toString('base64');
    responses['/api/x2go/poll'] = { success: true, message: { type: 'frame', frame: {
      width: 2, height: 1, x: -1, y: -1, cacheId: 0, windowId: 0,
      regions: [{ sourceId: 0, sourceX: 0, sourceY: 0, x: 0, y: 0, width: 2, height: 1, data: pngHeader }] } } };
    const savedContext = window.HTMLCanvasElement.prototype.getContext;
    const savedBitmap = window.createImageBitmap;
    window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
      createImageData: (w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4) }),
      putImageData() {}, drawImage() {},
      getImageData: (_x: number, _y: number, w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4).fill(42) })
    }));
    window.createImageBitmap = async () => ({ width: 2, height: 1, close() {} });
    const savedResizeObserver = window.ResizeObserver;
    let resizeObserver!: FakeResizeObserver;
    let surfaceWidth = 1024, surfaceHeight = 768;
    const surface = doc.getElementById('x2goSurface');
    Object.defineProperty(surface, 'clientWidth', { configurable: true, get: () => surfaceWidth });
    Object.defineProperty(surface, 'clientHeight', { configurable: true, get: () => surfaceHeight });
    class FakeResizeObserver {
      callback: () => void;
      target: unknown;
      disconnected = false;
      constructor(callback: () => void) { this.callback = callback; resizeObserver = this; }
      observe(target: unknown) { this.target = target; }
      disconnect() { this.disconnected = true; }
    }
    window.ResizeObserver = FakeResizeObserver as unknown as typeof ResizeObserver;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    check('KDrive detection describes the viewer as experimental',
      text('remoteDesktopStatus').includes('experimental'));
    await window.launchRemoteDesktop();
    await new Promise(resolve => setTimeout(resolve, 60));
    const openedX2Go = calls.filter(call => call.path === '/api/x2go/open').pop();
    const openedX2GoBody = openedX2Go && JSON.parse(openedX2Go.options.body);
    check('X2Go launch opens the tab-bound experimental viewer',
      openedX2GoBody && openedX2GoBody.desktop === 'MATE' && openedX2GoBody.tab === 1 &&
      doc.getElementById('x2goViewerModal').classList.contains('open') &&
      !!doc.querySelector('#x2goSurface canvas'));
    check('the viewer polls and paints the backend main frame',
      calls.some(call => call.path === '/api/x2go/poll') && text('x2goViewerStatus') === 'X2Go desktop');
    responses['/api/x2go/poll'] = { success: true, message: null };
    surfaceWidth = 800; surfaceHeight = 600;
    resizeObserver.callback();
    resizeObserver.callback();
    await new Promise(resolve => setTimeout(resolve, 220));
    const geometryCalls = calls.filter(call => call.path === '/api/x2go/input' && JSON.parse(call.options.body).geometry);
    check('resizing the X2Go viewer sends the new geometry once',
      resizeObserver.target === surface && geometryCalls.length === 1 &&
      JSON.parse(geometryCalls[0].options.body).geometry.width === 800 &&
      JSON.parse(geometryCalls[0].options.body).geometry.height === 600);
    const xcanvas = doc.querySelector('#x2goSurface canvas');
    if (xcanvas) {
      xcanvas.focus();
      xcanvas.dispatchEvent(new window.KeyboardEvent('keydown', { bubbles: true, cancelable: true, code: 'KeyA', key: 'a' }));
      xcanvas.dispatchEvent(new window.KeyboardEvent('keyup', { bubbles: true, cancelable: true, code: 'KeyA', key: 'a' }));
    }
    await new Promise(resolve => setTimeout(resolve, 40));
    check('viewer keyboard input reaches the tab-bound bridge',
      calls.filter(call => call.path === '/api/x2go/input').length >= 2 &&
      JSON.parse(calls.filter(call => call.path === '/api/x2go/input').pop()!.options.body).generation === '1');
    if (xcanvas) xcanvas.dispatchEvent(new window.KeyboardEvent('keydown', { bubbles: true, cancelable: true, code: 'Escape', key: 'Escape' }));
    check('Escape in the focused desktop is sent to the server instead of closing it',
      doc.getElementById('x2goViewerModal').classList.contains('open'));
    window.closeX2GoViewer();
    check('closing the viewer disconnects its resize observer', resizeObserver.disconnected);
    window.ResizeObserver = savedResizeObserver;
    Reflect.deleteProperty(surface, 'clientWidth');
    Reflect.deleteProperty(surface, 'clientHeight');
    await new Promise(resolve => setTimeout(resolve, 20));
    check('closing the viewer requests agent cleanup', calls.some(call => call.path === '/api/x2go/close' && JSON.parse(call.options.body).generation === '1'));
    // If the user closes while startup is still in flight, a later successful
    // answer must not leak the newly started remote agent.
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    const realX2GoRequest = window.SSHBossTransport.request;
    let finishX2GoOpen!: ((reply: JsonBody) => void) | undefined;
    window.SSHBossTransport.request = (method: string, path: string, body: JsonBody) => path === '/api/x2go/open'
      ? new Promise(resolve => { finishX2GoOpen = resolve; }) : realX2GoRequest.call(window.SSHBossTransport, method, path, body);
    const closesBeforeCancel = calls.filter(call => call.path === '/api/x2go/close').length;
    const pendingX2Go = window.launchRemoteDesktop();
    await new Promise(resolve => setTimeout(resolve, 20));
    window.closeX2GoViewer();
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    const firstFinishX2GoOpen = finishX2GoOpen;
    await window.launchRemoteDesktop();
    check('a new viewer cannot replace one whose startup is being cancelled',
      finishX2GoOpen === firstFinishX2GoOpen && !doc.getElementById('x2goViewerModal').classList.contains('open'));
    window.closeModal('remoteDesktopModal');
    if (finishX2GoOpen) finishX2GoOpen({success: true, generation: '2'});
    await pendingX2Go;
    await new Promise(resolve => setTimeout(resolve, 20));
    check('cancelling startup closes a session that opens afterwards',
      !!finishX2GoOpen && calls.filter(call => call.path === '/api/x2go/close').length === closesBeforeCancel + 1 &&
      JSON.parse(calls.filter(call => call.path === '/api/x2go/close').pop()!.options.body).generation === '2' &&
      !doc.getElementById('x2goViewerModal').classList.contains('open'));
    window.SSHBossTransport.request = realX2GoRequest;
    const savedCoreForX2GoAndroid = window.SSHBossCore;
    window.SSHBossCore = new Proxy(savedCoreForX2GoAndroid, {
      get(target, key) {
        if (key === 'hostCapabilities') return () => target.hostCapabilities(window.__testHostCapabilities('android'));
        return Reflect.get(target, key);
      }
    });
    const opensBeforeAndroid = calls.filter(call => call.path === '/api/x2go/open').length;
    const externalLaunchesBeforeAndroid = calls.filter(call => call.path === '/api/desktop/launch').length;
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 50));
    await window.launchRemoteDesktop();
    check('Android X2Go launch uses the built-in viewer, not an external desktop launcher',
      calls.filter(call => call.path === '/api/x2go/open').length === opensBeforeAndroid + 1 &&
      calls.filter(call => call.path === '/api/desktop/launch').length === externalLaunchesBeforeAndroid &&
      doc.getElementById('x2goViewerModal').classList.contains('open'),
      JSON.stringify({ opensBeforeAndroid, opens: calls.filter(call => call.path === '/api/x2go/open').length, toast: text('toast') }));
    window.closeX2GoViewer();

    // Regression: Android X2Go never sends a stale port or host when active_tab is local/RDP
    // or when switching between SSH sessions on different ports.
    const savedStatusForAndroidPortCheck = responses['/api/status'];
    responses['/api/status'] = {
      ...savedStatusForAndroidPortCheck,
      tabs: [
        { id: 10, name: 'Local', connected: true, session: { protocol: 'local' }, local_dir: '/tmp/slowlocal', remote_dir: '/tmp/slowlocal' },
        { id: 11, name: 'RDP box', connected: true, session: { protocol: 'rdp', host: '10.0.0.8', port: 3389, username: 'user' }, local_dir: '/tmp/slowlocal', remote_dir: '/' },
        { id: 12, name: 'SSH 8022', connected: true, session: { protocol: 'sftp', host: '10.0.0.8', port: 8022, username: 'user' }, local_dir: '/tmp/slowlocal', remote_dir: '/' },
        { id: 13, name: 'SSH 2222', connected: true, session: { protocol: 'sftp', host: '10.0.0.9', port: 2222, username: 'user' }, local_dir: '/tmp/slowlocal', remote_dir: '/' },
      ],
      active_tab: 10,
    };
    await window.refreshStatus();
    doc.getElementById('remoteDesktopKind').value = 'rdp';
    window.openRemoteDesktop();
    await new Promise(resolve => setTimeout(resolve, 40));
    doc.getElementById('remoteDesktopPort').value = '50';
    window.remoteDesktopSelectionChanged();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 40));
    const check8022 = calls.filter(call => call.path === '/api/desktop/check').pop();
    const check8022Body = check8022 && JSON.parse(check8022.options.body);
    check('Android X2Go falls back from non-SSH active tab and syncs non-22 SSH port',
      check8022Body && check8022Body.tab === 12 && check8022Body.kind === 'x2go' &&
      check8022Body.host === '' && check8022Body.port === 8022 &&
      doc.getElementById('remoteDesktopPort').disabled);
    const remoteDesktopTab = doc.getElementById('remoteDesktopTab');
    remoteDesktopTab.value = '13';
    remoteDesktopTab.dispatchEvent(new window.Event('change', { bubbles: true }));
    await new Promise(resolve => setTimeout(resolve, 40));
    const check2222 = calls.filter(call => call.path === '/api/desktop/check').pop();
    const check2222Body = check2222 && JSON.parse(check2222.options.body);
    check('Switching SSH session in Remote Desktop updates X2Go port to match selected session',
      check2222Body && check2222Body.tab === 13 && check2222Body.kind === 'x2go' &&
      check2222Body.host === '' && check2222Body.port === 2222);
    window.openRemoteDesktop(11);
    await new Promise(resolve => setTimeout(resolve, 40));
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 40));
    const checkFromRdp = calls.filter(call => call.path === '/api/desktop/check').pop();
    const checkFromRdpBody = checkFromRdp && JSON.parse(checkFromRdp.options.body);
    check('Switching from RDP tab to X2Go on Android selects SSH carrier and clears RDP host/port',
      checkFromRdpBody && checkFromRdpBody.tab === 12 && checkFromRdpBody.kind === 'x2go' &&
      checkFromRdpBody.host === '' && checkFromRdpBody.port === 8022);
    window.closeModal('remoteDesktopModal');
    responses['/api/status'] = savedStatusForAndroidPortCheck;
    await window.refreshStatus();

    window.SSHBossCore = savedCoreForX2GoAndroid;
    window.HTMLCanvasElement.prototype.getContext = savedContext;
    window.createImageBitmap = savedBitmap;
    delete responses['/api/x2go/open']; delete responses['/api/x2go/input'];
    delete responses['/api/x2go/poll']; delete responses['/api/x2go/close'];

    // Mosh option in Site Manager and inspectable Mosh server installer modal.
    window.fillSiteForm({
      name: 'Mosh site', protocol: 'sftp', host: 'mosh.example.test', port: 22,
      username: 'ops', mosh: true, mosh_port: '60010:60020'
    });
    const moshForm = window.currentSiteForm();
    check('site form round-trips Mosh option and UDP port range',
      moshForm.mosh === true && moshForm.mosh_port === '60010:60020' &&
      doc.getElementById('siteMoshSettings').open === true);
    window.newSite();
    check('new site defaults Mosh off with collapsed settings',
      window.currentSiteForm().mosh === false &&
      window.currentSiteForm().mosh_port === '' &&
      doc.getElementById('siteMoshSettings').open === false);

    {
      const savedTermResp = responses['/api/session/terminal'];
      const moshWindows: InvokeArgs[] = [];
      internals.invoke = async (command: string, args: InvokeArgs) => {
        if (command === 'sshboss_open_terminal_window') {
          moshWindows.push(args);
          return { label: 'terminal-mosh-test' };
        }
        return originalInvoke(command, args);
      };
      const fakeMoshScript = '#!/bin/bash\necho install-mosh-server\n';
      const realMoshTransport = window.SSHBossTransport.request;
      window.SSHBossTransport.request = async (method: string, path: string, body: JsonBody) => {
        if (path === '/api/session/terminal' && body && body.mosh && !body.force_ssh && !window.__moshInstalledTest) {
          return {
            success: false,
            mosh_missing: true,
            available: false,
            checked: true,
            via_ssh: true,
            can_install: true,
            host: '127.0.0.1',
            port: 22,
            mosh_port: '60010:60020',
            reason: 'Mosh server (mosh-server) was not found on 127.0.0.1.',
            install_script: fakeMoshScript,
          };
        }
        if (path === '/api/session/terminal' && body && body.mosh && window.__moshInstalledTest) {
          calls.push({ path, url: path, options: { method, body: JSON.stringify(body) } });
          return { success: true, terminal: 'term-mosh-1', transport: 'mosh', udp_port: 60011, cols: 100, rows: 30 };
        }
        return realMoshTransport.call(window.SSHBossTransport, method, path, body);
      };
      window.__moshInstalledTest = false;
      const moshMissingOpened = await window.openTerminal(null, false, null, { mosh: true });
      check('missing mosh-server opens the inspectable Mosh setup modal instead of a broken shell',
        moshMissingOpened === false &&
        doc.getElementById('moshSetupModal').classList.contains('open') &&
        doc.getElementById('moshSetupPrompt').style.display === 'block' &&
        !doc.getElementById('moshInstallBtn').disabled &&
        doc.getElementById('moshOpenBtn').disabled &&
        doc.getElementById('moshScriptDetails').open &&
        doc.getElementById('moshScript').textContent === fakeMoshScript);

      const moshInputsBefore = calls.filter(call => call.path === '/api/terminal/input').length;
      doc.getElementById('moshScriptDetails').open = false;
      await window.installMoshOnServer();
      check('a collapsed Mosh installer preview is reopened without executing the script',
        doc.getElementById('moshScriptDetails').open &&
        calls.filter(call => call.path === '/api/terminal/input').length === moshInputsBefore);

      await window.installMoshOnServer();
      const moshTermCalls = calls.filter(call => call.path === '/api/session/terminal');
      const lastTermOpenBody = JSON.parse(moshTermCalls.at(-1)!.options.body);
      const lastMoshInput = JSON.parse(calls.filter(call => call.path === '/api/terminal/input').at(-1)!.options.body);
      const decodedMoshCmd = Buffer.from(lastMoshInput.data, 'base64').toString();
      check('approving Mosh install opens a standard SSH terminal (force_ssh) and runs the reviewed script',
        lastTermOpenBody.force_ssh === true &&
        decodedMoshCmd.includes('base64 -d | bash') &&
        Buffer.from(decodedMoshCmd.match(/'([^']+)'/)![1], 'base64').toString().includes('install-mosh-server'));

      // Re-open Mosh setup, verify Check enables Open Mosh terminal, and launch Mosh window.
      await window.openTerminal(null, false, null, { mosh: true });
      responses['/api/mosh/check'] = {
        success: true, available: true, checked: true, via_ssh: true,
        host: '127.0.0.1', port: 22, mosh_port: '60010:60020',
        can_install: true, install_script: fakeMoshScript,
      };
      await window.checkMoshServer();
      check('checking Mosh after installation enables Open Mosh terminal',
        !doc.getElementById('moshOpenBtn').disabled &&
        doc.getElementById('moshSetupPrompt').style.display === 'none');
      window.__moshInstalledTest = true;
      const retriedMosh = await window.retryOpenMoshTerminal();
      check('retrying Mosh opens a Mosh-titled terminal window',
        retriedMosh === true &&
        moshWindows.some(w => w.terminal === 'term-mosh-1' && String(w.title).includes('Mosh')));

      // Fallback button opens standard SSH terminal with force_ssh: true.
      window.__moshInstalledTest = false;
      await window.openTerminal(null, false, null, { mosh: true });
      const fbOpened = await window.fallbackMoshToSshTerminal();
      const fbBody = JSON.parse(calls.filter(call => call.path === '/api/session/terminal').at(-1)!.options.body);
      check('Open SSH terminal instead bypasses Mosh via force_ssh',
        fbOpened === true && fbBody.force_ssh === true);

      delete window.__moshInstalledTest;
      delete responses['/api/mosh/check'];
      window.SSHBossTransport.request = realMoshTransport;
      responses['/api/session/terminal'] = savedTermResp;
    }

    internals.invoke = originalInvoke;

    // ---- Telnet: a terminal-only tab over the Telnet stream ----
    {
      const savedTelnetStatus = responses['/api/status'];
      const savedTelnetResp = responses['/api/session/terminal'];
      const telnetWindows: InvokeArgs[] = [];
      internals.invoke = async (command: string, args: InvokeArgs) => {
        if (command === 'sshboss_open_terminal_window') {
          telnetWindows.push(args);
          return { label: 'terminal-telnet-test' };
        }
        return originalInvoke(command, args);
      };
      // The page's own transport receives the service's telnet transport tag.
      const realTelnetTransport = window.SSHBossTransport.request;
      window.SSHBossTransport.request = async (method: string, path: string, body: JsonBody) => {
        if (path === '/api/session/terminal') {
          calls.push({ path, url: path, options: { method, body: JSON.stringify(body) } });
          return { success: true, terminal: 'term-telnet-1', transport: 'telnet', cols: 100, rows: 30 };
        }
        return realTelnetTransport.call(window.SSHBossTransport, method, path, body);
      };
      responses['/api/status'] = {
        ...savedTelnetStatus,
        tabs: [{
          id: 1, name: 'telnet box', connected: true,
          session: { protocol: 'telnet', host: '127.0.0.1', port: 23, username: 'user' },
          remote_dir: '', local_dir: '/tmp/slowlocal', observed_hostkey: '', error: ''
        }],
        active_tab: 1,
      };
      const telnetListBefore = calls.filter(call => call.path === '/api/remote/list').length;
      await window.refreshStatus();
      await window.loadRemote('/tmp/slowremote');
      check('a Telnet tab has no directory listing, and its pane offers the terminal instead',
        calls.filter(call => call.path === '/api/remote/list').length === telnetListBefore &&
        doc.getElementById('remoteTelnetNotice').hidden === false &&
        doc.getElementById('remoteDirEmptyState').hidden === true &&
        doc.getElementById('remoteEmptyHub').hidden === true);

      const openedTelnet = await window.openTerminal();
      check('a Telnet terminal opens a Telnet-titled window over the telnet transport',
        openedTelnet === true &&
        telnetWindows.some(w => w.terminal === 'term-telnet-1' && String(w.title).includes('Telnet')));

      // The remote pane of a Telnet tab is a terminal: its file toolbar (the
      // navigation, path and create groups), the cross-server copy button and
      // the Mosh item - which needs SSH - are not offered where they could
      // only fail.
      const telnetPane = doc.getElementById('remotePane')!;
      const fxpBtn = doc.getElementById('remoteFxpBtn') as HTMLElement;
      const moshItem = doc.getElementById('openMoshTerminalMenuItem') as HTMLElement;
      check('a Telnet tab hides its remote file toolbar and the cross-server copy button',
        telnetPane.getAttribute('data-files-hidden') === 'true' && fxpBtn.hidden === true);
      // The stylesheet is what actually hides the toolbar, so the shipped CSS
      // is checked for the rule that does it.
      check('the remote pane stylesheet hides the toolbar of a tab with no files',
        /\.pane\[data-files-hidden="true"\] \.pane-nav-group[\s\S]*\.pane\[data-files-hidden="true"\] \.path-input-group[\s\S]*\.pane\[data-files-hidden="true"\] \.pane-create-group\s*\{\s*display:\s*none;?\s*\}/
          .test(themeCss));
      check('the Mosh command is not offered on a Telnet tab',
        Boolean(moshItem) && moshItem.hidden === true);

      // Leaving the Telnet tab puts the file toolbar and the Mosh command
      // back: the pane is only file-less while a Telnet tab is active.
      responses['/api/status'] = savedTelnetStatus;
      await window.refreshStatus();
      check('a non-Telnet tab gets its remote file toolbar back',
        telnetPane.getAttribute('data-files-hidden') === null &&
        fxpBtn.hidden === false &&
        moshItem.hidden === false);
      window.SSHBossTransport.request = realTelnetTransport;
      internals.invoke = originalInvoke;
      responses['/api/status'] = savedTelnetStatus;
      responses['/api/session/terminal'] = savedTelnetResp;
      await window.refreshStatus();
    }

    /* The Android path starts here: a touch host, no OS windows. */
    window.SSHBossCore = asPlatform('android');

    await window.openTerminal();
    await new Promise(resolve => setTimeout(resolve, 120));
    check('the terminal is only opened once its modal is on screen',
      openedVisible === true, String(openedVisible));
    check('the shell output reaches the terminal',
      painted.join('').indexOf('user@host:~$ ls') >= 0, JSON.stringify(painted.slice(0, 3)));
    check('the terminal asks for the frame of the id the backend answered with',
      calls.some(call => call.path === '/api/terminal/frame' && call.url!.indexOf('terminal=77') >= 0),
      JSON.stringify(calls.filter(call => call.path === '/api/terminal/frame').map(call => call.url)));
    /* The Android path has no OS window, so the terminal is the in-page one -
     * and a canvas cannot raise a soft keyboard. Without the attachment the
     * pane is a picture of a shell nobody can type into, which is exactly what
     * it was. */
    const terminalInput = doc.querySelector('#terminalScreen textarea');
    check('the in-page terminal carries an element that can raise a keyboard',
      !!terminalInput, String(!!terminalInput));
    if (terminalInput) {
      terminalInput.value = 'l';
      terminalInput.dispatchEvent(new window.Event('input'));
      await new Promise(resolve => setTimeout(resolve, 60));
      const typed = calls.filter(call => call.path === '/api/terminal/input')
        .map(call => JSON.parse(call.options.body));
      check('a character typed on a phone reaches the shell',
        typed.some(body => window.atob(body.data) === 'l'),
        JSON.stringify(typed.map(body => window.atob(body.data))));
      check('the typed character does not stay in the field',
        terminalInput.value === '', JSON.stringify(terminalInput.value));
    }

    /* A long press selects text, and a phone has no Ctrl+Shift+C: the bar is
     * the only way that selection becomes usable in another app. */
    const selectionBar = doc.getElementById('terminalSelectionBar');
    check('the copy bar is out of the way until something is selected',
      !!selectionBar && selectionBar.hidden === true, String(selectionBar && selectionBar.hidden));
    check('terminal footer exposes copy all and help without a copy selected button', !!doc.querySelector('#terminalModal button[data-click-action="viewer-terminal-copy-all"]') && !!doc.querySelector('#terminalModal button[data-click-action="viewer-terminal-help"]') && !doc.getElementById('terminalCopySelected'));
    const shrink = doc.querySelector('#terminalModal button[aria-label="Decrease terminal text size"]');
    const grow = doc.querySelector('#terminalModal button[aria-label="Increase terminal text size"]');
    const terminalModalEl = doc.getElementById('terminalModal');
    const terminalModalBox = terminalModalEl && terminalModalEl.querySelector('.modal-box');
    check('Android terminal modal spans full display width without inline max-width or horizontal padding',
      !!terminalModalEl && terminalModalEl.classList.contains('terminal-fullscreen') &&
      !!terminalModalBox && !terminalModalBox.getAttribute('style') &&
      themeCss.includes('#terminalModal.terminal-fullscreen') &&
      themeCss.includes('padding: env(safe-area-inset-top, 0) 0 0 0;'));
    check('embedded terminal exposes both text size buttons', !!shrink && !!grow);
    check('embedded terminal opens at 11px default font size', painted.includes('initialSize:11'), JSON.stringify(painted));
    shrink.click(); grow.click(); grow.click();
    check('embedded terminal size buttons adjust by a single step and persist font size',
      painted.includes('size:-1->10') && painted.includes('size:1->11') && painted.includes('size:1->12') &&
      window.localStorage.getItem('sshboss-terminal-font-size') === '12',
      JSON.stringify(painted) + ' | saved=' + window.localStorage.getItem('sshboss-terminal-font-size'));
    await window.copyTerminalAllText();
    lastWindow.selectAll();
    check('selecting text offers to copy it',
      selectionBar.hidden === false && !!selectionBar.querySelector('button[data-click-action="viewer-terminal-copy-selection"]'),
      String(selectionBar.hidden));
    await window.copyTerminalSelection();
    check('copying from the terminal selection bar closes the bar',
      selectionBar.hidden === true, String(selectionBar.hidden));
    lastWindow.selectAll();
    await window.clearTerminalSelection();
    await new Promise(resolve => setTimeout(resolve, 20));
    check('clearing the selection puts the bar away',
      selectionBar.hidden === true, String(selectionBar.hidden));

    check('the screen title follows the model',
      doc.getElementById('terminalModal').querySelector('.modal-header span').textContent.includes('web-1'),
      doc.getElementById('terminalModal').querySelector('.modal-header span').textContent);
    window.closeTerminal();
    await new Promise(resolve => setTimeout(resolve, 60));

    /* A backend that refuses the frame. The page has to say so: a silent
     * retry loop is indistinguishable from a shell that has not woken up. */
    responses['/api/terminal/frame'] = {
      success: false, error: 'This terminal is no longer open.' };
    await window.openTerminal();
    check('reopening embedded terminal restores the remembered font size',
      painted.includes('initialSize:12'), JSON.stringify(painted));
    await new Promise(resolve => setTimeout(resolve, 500));
    check('a terminal the backend refuses is reported, not left black',
      lastLogLine().indexOf('The terminal session ended.') >= 0 ||
      !doc.getElementById('terminalModal').classList.contains('open'),
      lastLogLine() + ' | open=' + doc.getElementById('terminalModal').classList.contains('open'));
    window.closeTerminal();
    await new Promise(resolve => setTimeout(resolve, 60));

    /* The other silence: the channel is open and the shell never starts,
     * because the server refused the pty or the shell. It is only
     * distinguishable from a slow prompt by the reason the server gave, so
     * the page has to show that reason and not just "the session ended". */
    responses['/api/terminal/frame'] = {
      success: true, dirty: true, alive: false,
      error: 'The server refused to start an interactive shell on this connection.',
      frame: frameOf('') };
    await window.openTerminal();
    await new Promise(resolve => setTimeout(resolve, 200));
    check('a shell the server refused names the reason, not just the ending',
      lastLogLine().indexOf('refused to start an interactive shell') >= 0, lastLogLine());
    window.closeTerminal();
    await new Promise(resolve => setTimeout(resolve, 60));

    /* The shell and the tab's session run over one connection, so a server
     * that was told to shut down ends both. The backend says so while
     * answering the frame that reported the ending, and the page has to ask
     * for the status again at that moment: the badge is otherwise drawn from a
     * poll that runs every fifteen seconds, and a tab still saying
     * "connected" beside a terminal that says the session ended is the thing
     * the person looking at both windows sees first. */
    {
      responses['/api/terminal/frame'] = {
        success: true, dirty: true, alive: false,
        error: 'The connection to the server ended.', frame: frameOf('') };
      const statuses = () => calls.filter(call => call.path === '/api/status').length;
      const before = statuses();
      await window.openTerminal();
      await new Promise(resolve => setTimeout(resolve, 200));
      check('an ended shell asks what became of its tab',
        statuses() > before, 'status calls before=' + before + ' after=' + statuses());
      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 60));
      responses['/api/terminal/frame'] = {
        success: true, dirty: true, alive: true, error: null,
        frame: frameOf('user@host:~$ ', 'web-1 — Terminal') };
    }

    /* Closing a terminal closes the shell, not just the picture of it.
     *
     * The window is the only thing that knows the session exists, and the
     * remote PTY lives on the server until something tells it to stop. Every
     * close must not leave that shell running on the far side, holding its
     * channel and a process, for as long as the app was open. */
    {
      // The checks above deliberately left a refusing frame in place; a
      // terminal that cannot paint would fail for the wrong reason here.
      responses['/api/terminal/frame'] = {
        success: true, dirty: true, alive: true, error: null,
        frame: frameOf('user@host:~$ ', 'web-1 — Terminal') };
      const closings = calls.filter(call => call.path === '/api/terminal/close');
      const before = closings.length;
      await window.openTerminal();
      await new Promise(resolve => setTimeout(resolve, 120));
      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 120));
      const after = calls.filter(call => call.path === '/api/terminal/close').length;
      check('closing a terminal ends the shell it was showing',
        after > before, 'close calls before=' + before + ' after=' + after);
    }

    /* The Terminal tab on a phone is a button, not a panel.
     *
     * There is no Terminal *pane* in the page - the modal is the terminal - so
     * tapping the tab has to open it. Acting only on a change of pane made the
     * tab work once: closing the modal leaves the tab selected, so the next tap
     * changed nothing and opened nothing. That is the "I can't open the
     * terminal" report, and it is what this check is for. */
    {
      const navTerminal = doc.querySelector('#mobileBottomNav [data-pane="terminal"]');
      check('the touch shell offers a Terminal tab', !!navTerminal,
        String(!!navTerminal));
      if (navTerminal) {
        // Leave the shell on another pane, open the terminal, close it, and tap
        // the very same tab again while it is still the selected pane.
        doc.querySelector('#mobileBottomNav [data-pane="local"]').click();
        await new Promise(resolve => setTimeout(resolve, 40));
        navTerminal.click();
        await new Promise(resolve => setTimeout(resolve, 200));
        const openedByTab = doc.getElementById('terminalModal').classList.contains('open');
        window.closeTerminal();
        await new Promise(resolve => setTimeout(resolve, 120));
        const closedByButton = !doc.getElementById('terminalModal').classList.contains('open');
        navTerminal.click();
        await new Promise(resolve => setTimeout(resolve, 200));
        check('the Terminal tab opens the terminal', openedByTab, 'open=' + openedByTab);
        check('closing it leaves the tab selected so it can be tapped again', closedByButton,
          'modal open=' + doc.getElementById('terminalModal').classList.contains('open'));
        check('a second tap on the already-selected Terminal tab opens it again',
          doc.getElementById('terminalModal').classList.contains('open'),
          'pane=' + (doc.getElementById('appShell') || doc.body).dataset.mobilePane +
          ' open=' + doc.getElementById('terminalModal').classList.contains('open'));
        window.closeTerminal();
        await new Promise(resolve => setTimeout(resolve, 120));
      }
    }

    /* Closing a terminal while a selection is open must not leave the next one
     * without its keys.
     *
     * The Esc/Ctrl/arrow row is hidden while a selection is open, and the code
     * that hid it only ran when a terminal existed. Closing mid-selection
     * therefore skipped the update and left the attribute set, so the row was
     * still hidden the next time a terminal opened - and a phone has no other
     * source for Esc, Ctrl or the cursor keys.
     */
    {
      const keysRow = doc.getElementById('terminalExtraKeys');
      const navLocal = doc.querySelector('#mobileBottomNav [data-pane="local"]');
      const navTerminal2 = doc.querySelector('#mobileBottomNav [data-pane="terminal"]');
      if (navLocal) navLocal.click();
      await new Promise(resolve => setTimeout(resolve, 40));
      navTerminal2.click();
      await new Promise(resolve => setTimeout(resolve, 200));
      check('the extra-keys row is on screen for an open terminal',
        keysRow.hidden === false, String(keysRow.hidden));
      // Open a selection the way the page sees one, then close under it.
      lastWindow.selectAll();
      await new Promise(resolve => setTimeout(resolve, 40));
      check('a selection hides the key row it would type through',
        keysRow.hidden === true, String(keysRow.hidden));
      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 120));
      navTerminal2.click();
      await new Promise(resolve => setTimeout(resolve, 250));
      check('the next terminal still has its keys after a close mid-selection',
        keysRow.hidden === false && doc.getElementById('terminalModal').classList.contains('open'),
        'hidden=' + keysRow.hidden +
        ' open=' + doc.getElementById('terminalModal').classList.contains('open'));
      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 120));
    }

    // Android mobile terminal survival across app switches + WebView reload reattachment.
    {
      const savedCoreTermBg = window.SSHBossCore;
      const savedTransfersBg = responses['/api/transfers'];
      const savedTermListBg = responses['/api/terminal/list'];
      let termFgStarts: [title: string, ongoing: number][] = [];
      let termFgStops = 0;

      responses['/api/transfers'] = { transfers: [], paused: false };
      await window.refreshQueue();
      const FakeForegroundBridge = function (this: JsonBody) {
        this.available = true;
        this.isRunning = false;
        this.start = async (title: string, ongoing: number) => {
          termFgStarts.push([title, ongoing]);
          this.isRunning = true;
          return true;
        };
        this.update = async () => true;
        this.stop = async () => {
          termFgStops += 1;
          this.isRunning = false;
          return true;
        };
      };
      window.SSHBossCore = new Proxy(realCore, {
        get(target, key) {
          if (key === 'hostCapabilities') {
            return () => target.hostCapabilities(window.__testHostCapabilities('android'));
          }
          if (key === 'ForegroundTransferBridge') {
            return FakeForegroundBridge;
          }
          const value = Reflect.get(target, key);
          return typeof value === 'function' ? value.bind(target) : value;
        }
      });

      await window.openTerminal();
      await new Promise(resolve => setTimeout(resolve, 120));
      check('opening an Android terminal starts the foreground service keepalive immediately',
        termFgStarts.length >= 1 && termFgStarts[0][1] === 1 && termFgStops === 0,
        JSON.stringify({ starts: termFgStarts, stops: termFgStops }));

      await window.refreshQueue();
      check('empty transfer queue poll keeps Android foreground service running while terminal is open',
        termFgStops === 0 && doc.getElementById('terminalModal').classList.contains('open'),
        'stops=' + termFgStops);

      let fakeVisibility = 'hidden';
      Object.defineProperty(doc, 'visibilityState', {
        configurable: true,
        get: () => fakeVisibility
      });
      doc.dispatchEvent(new window.Event('visibilitychange'));
      await new Promise(resolve => setTimeout(resolve, 100));
      fakeVisibility = 'visible';
      doc.dispatchEvent(new window.Event('visibilitychange'));
      await new Promise(resolve => setTimeout(resolve, 80));
      check('Android terminal modal stays open and alive across app-switch visibility transitions',
        doc.getElementById('terminalModal').classList.contains('open') && termFgStops === 0,
        'open=' + doc.getElementById('terminalModal').classList.contains('open') + ' stops=' + termFgStops);

      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 80));
      check('closing the Android terminal stops the foreground service when no transfers are active',
        termFgStops === 1 && !doc.getElementById('terminalModal').classList.contains('open'),
        'stops=' + termFgStops);

      termFgStarts = [];
      termFgStops = 0;
      responses['/api/terminal/list'] = {
        success: true,
        terminals: [{ terminal: 'term-surviving-42', tab: 1, transport: 'mosh', cols: 80, rows: 24, alive: true, title: 'mosh@prod' }]
      };
      const reattached = await window.restoreOpenInPageTerminal();
      await new Promise(resolve => setTimeout(resolve, 100));
      check('restoreOpenInPageTerminal reattaches a surviving backend terminal and restarts foreground keepalive',
        reattached === true &&
        doc.getElementById('terminalModal').classList.contains('open') &&
        termFgStarts.length >= 1,
        JSON.stringify({ reattached, starts: termFgStarts }));
      responses['/api/terminal/list'] = { success: true, terminals: [] };
      window.closeTerminal();
      await new Promise(resolve => setTimeout(resolve, 80));

      Reflect.deleteProperty(doc, 'visibilityState');
      window.SSHBossCore = savedCoreTermBg;
      responses['/api/transfers'] = savedTransfersBg;
      if (savedTermListBg === undefined) delete responses['/api/terminal/list'];
      else responses['/api/terminal/list'] = savedTermListBg;
    }

    window.SSHBossCore = realCore;
    Reflect.deleteProperty(window.SSHBossCore, 'terminalWindow');
  }

  /* Transfer default resume alignment, S3 object versions, WebDAV locks/properties,
   * X2Go session resume/suspend/terminate, and Android tunneled desktop launch. */
  {
    const savedPrefDoc = responses['/api/preferences'].preferences;
    responses['/api/preferences'].preferences = Object.assign({}, savedPrefDoc, { resume: false });
    await window.resetTransferSettings();
    check('resetting transfer settings defaults resume to false',
      doc.getElementById('transferResume').checked === false &&
      window.transferOptions().resume === false);
    window.closeModal('transferModal');
    responses['/api/preferences'].preferences = savedPrefDoc;
    await window.loadTransferSettings();

    responses['/api/s3/versions'] = {
      success: true,
      versions: [
        { key: '/Remote/report.csv', version_id: 'ver-2', is_latest: true, is_delete_marker: false, size: 128, mtime: 1700000100 },
        { key: '/Remote/report.csv', version_id: 'ver-1', is_latest: false, is_delete_marker: false, size: 64, mtime: 1700000000 }
      ]
    };
    responses['/api/s3/version-download'] = { success: true, task_id: 99 };
    responses['/api/s3/version-delete'] = { success: true };
    doc.getElementById('s3VersionsName').value = 'report.csv';
    await window.openS3Versions();
    check('S3 object versions modal lists returned versions',
      doc.getElementById('s3VersionsModal').classList.contains('open') &&
      doc.querySelectorAll('#s3VersionsList tr').length === 2 &&
      text('s3VersionsList').includes('ver-2'));
    await window.downloadS3Version('report.csv', 'ver-1');
    const s3DlCall = calls.filter(call => call.path === '/api/s3/version-download').pop()!;
    check('S3 version download queues the selected version_id',
      !!s3DlCall && JSON.parse(s3DlCall.options.body).version_id === 'ver-1');
    check('S3 version resume is opt-in by default', !doc.getElementById('s3VersionResume').checked && JSON.parse(s3DlCall.options.body).resume === false);
    doc.getElementById('s3VersionResume').checked = true;
    await window.downloadS3Version('report.csv', 'ver-1');
    const resumedVersion = JSON.parse(calls.filter(call => call.path === '/api/s3/version-download').pop()!.options.body);
    check('S3 version resume sends the selected version and explicit flag', resumedVersion.resume === true && resumedVersion.version_id === 'ver-1');
    await window.openS3Versions();
    check('S3 version resume approval is not persisted across dialogs', !doc.getElementById('s3VersionResume').checked);
    await window.deleteS3Version('report.csv', 'ver-1');
    const s3DelCall = calls.filter(call => call.path === '/api/s3/version-delete').pop();
    check('S3 version delete posts the selected version_id',
      !!s3DelCall && JSON.parse(s3DelCall.options.body).version_id === 'ver-1');
    window.closeModal('s3VersionsModal');
    delete responses['/api/s3/versions'];
    delete responses['/api/s3/version-download'];
    delete responses['/api/s3/version-delete'];

    responses['/api/dav/lock'] = { success: true, path: '/Remote/report.csv', token: 'opaquelocktoken:test-123' };
    responses['/api/dav/unlock'] = { success: true, path: '/Remote/report.csv' };
    responses['/api/dav/property'] = { success: true, path: '/Remote/report.csv', property: 'tag', value: 'approved' };
    doc.getElementById('davResourceName').value = 'report.csv';
    window.openDavTools();
    await window.lockDavResource();
    check('WebDAV lock populates the returned lock token',
      doc.getElementById('davLockToken').value === 'opaquelocktoken:test-123');
    await window.unlockDavResource();
    const davUnlockCall = calls.filter(call => call.path === '/api/dav/unlock').pop();
    check('WebDAV unlock posts the lock token and clears it',
      !!davUnlockCall &&
      JSON.parse(davUnlockCall.options.body).token === 'opaquelocktoken:test-123' &&
      doc.getElementById('davLockToken').value === '');
    doc.getElementById('davPropName').value = 'tag';
    await window.getDavProperty();
    check('WebDAV get property populates the value field',
      doc.getElementById('davPropValue').value === 'approved');
    doc.getElementById('davPropValue').value = 'updated';
    await window.saveDavProperty();
    const davSetCall = calls.filter(call => call.path === '/api/dav/property').pop();
    check('WebDAV set property posts action set and value',
      !!davSetCall &&
      JSON.parse(davSetCall.options.body).action === 'set' &&
      JSON.parse(davSetCall.options.body).value === 'updated');
    window.closeModal('davToolsModal');
    delete responses['/api/dav/lock'];
    delete responses['/api/dav/unlock'];
    delete responses['/api/dav/property'];

    const savedCtx2 = window.HTMLCanvasElement.prototype.getContext;
    const savedBmp2 = window.createImageBitmap;
    window.HTMLCanvasElement.prototype.getContext = fakeContext(() => ({
      imageSmoothingEnabled: true, clearRect() {}, drawImage() {},
      getImageData: (_x: number, _y: number, w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4), width: w, height: h }),
      putImageData() {}
    }));
    window.createImageBitmap = async () => ({ width: 1024, height: 768, close() {} });
    responses['/api/desktop/check'] = {
      success: true, checked: true, available: true, via_ssh: true,
      desktop_checked: true, desktop: 'XFCE'
    };
    responses['/api/x2go/sessions'] = {
      success: true,
      sessions: [{ session_id: 'alice-50-1700000000_stDXFCE_dp24', display: 50, status: 'S', desktop: 'XFCE' }]
    };
    responses['/api/x2go/terminate'] = { success: true };
    responses['/api/x2go/open'] = { success: true, generation: '9', resumed: true };
    responses['/api/x2go/poll'] = { success: true, message: null };
    responses['/api/x2go/input'] = { success: true };
    responses['/api/x2go/suspend'] = { success: true };
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 40));
    await window.refreshX2GoSessions();
    check('X2Go session picker lists resumable sessions without cookies',
      doc.querySelectorAll('#x2goSessionSelect option').length === 2);
    doc.getElementById('x2goSessionSelect').value = 'alice-50-1700000000_stDXFCE_dp24';
    doc.getElementById('x2goClipboardOptIn').checked = true;
    const savedDecoder = window.TextDecoder;
    window.TextDecoder = TextDecoder;
    const savedClipboard = Object.getOwnPropertyDescriptor(window.navigator, 'clipboard');
    const remoteClipboardWrites: string[] = [];
    Object.defineProperty(window.navigator, 'clipboard', {configurable: true, value: {
      writeText: async (value: string) => { remoteClipboardWrites.push(value); },
      readText: async () => 'local clipboard'
    }});
    responses['/api/x2go/clipboard'] = { success: true };
    await window.launchRemoteDesktop();
    await new Promise(resolve => setTimeout(resolve, 40));
    const resumedOpen = calls.filter(call => call.path === '/api/x2go/open').pop();
    const resumedBody = resumedOpen ? JSON.parse(resumedOpen.options.body) : {};
    check('X2Go launch forwards resume_session_id and allow_clipboard',
      resumedBody.resume_session_id === 'alice-50-1700000000_stDXFCE_dp24' &&
      resumedBody.allow_clipboard === true);
    responses['/api/x2go/poll'] = { success: true, message: {type: 'selection', selection: {
      selection: 0, format: 0, chunkSize: 5, first: true, last: true, compressedSize: 0, total: 5, data: 'aGVsbG8='
    }} };
    await new Promise(resolve => setTimeout(resolve, 160));
    check('X2Go opted-in server selection reaches the local clipboard', remoteClipboardWrites.includes('hello'));
    responses['/api/x2go/poll'] = { success: true, message: {type: 'demand-selection', selection: 1} };
    await new Promise(resolve => setTimeout(resolve, 160));
    const clipboardCall = calls.filter(call => call.path === '/api/x2go/clipboard').pop();
    check('X2Go selection demand sends local clipboard text',
      !!clipboardCall && JSON.parse(clipboardCall.options.body).text === 'local clipboard' &&
      JSON.parse(clipboardCall.options.body).selection === 1);
    responses['/api/x2go/poll'] = { success: true, message: null };
    await window.suspendX2GoViewer();
    const suspendCall = calls.filter(call => call.path === '/api/x2go/suspend').pop();
    check('Suspending the X2Go viewer calls /api/x2go/suspend without /api/x2go/close',
      !!suspendCall && JSON.parse(suspendCall.options.body).generation === '9' &&
      !doc.getElementById('x2goViewerModal').classList.contains('open'));
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await window.refreshX2GoSessions();
    doc.getElementById('x2goSessionSelect').value = 'alice-50-1700000000_stDXFCE_dp24';
    responses['/api/x2go/poll'] = { success: true, message: {type: 'invalid'} };
    const suspendedBeforeFailure = calls.filter(call => call.path === '/api/x2go/suspend').length;
    const closedBeforeFailure = calls.filter(call => call.path === '/api/x2go/close').length;
    await window.launchRemoteDesktop();
    await new Promise(resolve => setTimeout(resolve, 60));
    check('A failed resumed X2Go viewer requests suspension rather than termination',
      calls.filter(call => call.path === '/api/x2go/suspend').length === suspendedBeforeFailure + 1 &&
      calls.filter(call => call.path === '/api/x2go/close').length === closedBeforeFailure);
    responses['/api/x2go/poll'] = { success: true, message: null };
    window.TextDecoder = savedDecoder;
    if (savedClipboard) Object.defineProperty(window.navigator, 'clipboard', savedClipboard);
    else Reflect.deleteProperty(window.navigator, 'clipboard');
    delete responses['/api/x2go/clipboard'];
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await window.refreshX2GoSessions();
    doc.getElementById('x2goSessionSelect').value = 'alice-50-1700000000_stDXFCE_dp24';
    const termBefore = calls.filter(call => call.path === '/api/x2go/terminate').length;
    mockState.confirmResult = false;
    await window.terminateSelectedX2GoSession();
    check('Cancelling X2Go termination preserves the selected session',
      calls.filter(call => call.path === '/api/x2go/terminate').length === termBefore);
    mockState.confirmResult = true;
    await window.terminateSelectedX2GoSession();
    const termCall = calls.filter(call => call.path === '/api/x2go/terminate').pop();
    check('Terminating a listed X2Go session posts session_id to /api/x2go/terminate',
      !!termCall && JSON.parse(termCall.options.body).session_id === 'alice-50-1700000000_stDXFCE_dp24');
    window.closeModal('remoteDesktopModal');
    window.HTMLCanvasElement.prototype.getContext = savedCtx2;
    window.createImageBitmap = savedBmp2;
    delete responses['/api/x2go/sessions'];
    delete responses['/api/x2go/terminate'];
    delete responses['/api/x2go/open'];
    delete responses['/api/x2go/poll'];
    delete responses['/api/x2go/input'];
    delete responses['/api/x2go/suspend'];

    const savedCoreForAndroid = window.SSHBossCore;
    let openedExternalUri: string | null = null;
    window.SSHBossCore = Object.assign({}, savedCoreForAndroid, {
      hostCapabilities: () => ({
        platform: 'android', desktopLaunchers: true, saf: true, share: true, separateWindows: false
      }),
      openExternalUri: async (uri: string) => { openedExternalUri = uri; return true; }
    });
    const externalLaunchesBeforeRdp = calls.filter(call => call.path === '/api/desktop/launch').length;
    window.openRemoteDesktop();
    const androidX2Go = doc.querySelector('#remoteDesktopKind option[value="x2go"]');
    check('Android offers the X2Go viewer alongside RDP',
      !!androidX2Go && !androidX2Go.disabled && !androidX2Go.hidden);
    doc.getElementById('remoteDesktopKind').value = 'rdp';
    window.remoteDesktopKindChanged();
    doc.getElementById('remoteDesktopTunnel').checked = true;
    await window.launchRemoteDesktop();
    check('Android RDP opens its credential dialog without an external viewer',
      doc.getElementById('rdpViewerModal').classList.contains('open') &&
      calls.filter(call => call.path === '/api/desktop/launch').length === externalLaunchesBeforeRdp &&
      openedExternalUri === null);
    window.closeBuiltinRdp();
    window.SSHBossCore = savedCoreForAndroid;

    // Editable & customizable installer scripts (Mosh, Remote Desktop, Preferences).
    const internals = window.__TAURI_INTERNALS__;
    const prevInvokeForScripts = internals.invoke;
    internals.invoke = async (command: string, args: InvokeArgs) => {
      if (command === 'sshboss_open_terminal_window') return { label: 'terminal-script-test' };
      return prevInvokeForScripts(command, args);
    };
    check('installer script views are editable textareas',
      doc.getElementById('moshScript').tagName === 'TEXTAREA' &&
      doc.getElementById('remoteDesktopScript').tagName === 'TEXTAREA' &&
      doc.getElementById('prefInstallScriptEditor').tagName === 'TEXTAREA');

    // 1. Mosh inline edit + UTF-8 base64 execution + save/reset custom script.
    responses['/api/session/terminal'] = {
      success: false, mosh_missing: true, via_ssh: true, can_install: true,
      host: '127.0.0.1', port: 2222,
      install_script: '#!/bin/bash\necho default-mosh\n',
      default_install_script: '#!/bin/bash\necho default-mosh\n',
      is_custom: false,
      reason: 'Mosh server (mosh-server) was not found on 127.0.0.1.'
    };
    await window.openTerminal(null, false, null, { mosh: true });
    const moshEditor = doc.getElementById('moshScript');
    moshEditor.value = '#!/bin/bash\n# édité\nsudo apt-get install -y mosh\n';
    moshEditor.dispatchEvent(new window.Event('input', { bubbles: true }));
    check('editing Mosh installer marks toolbar state as unsaved',
      text('moshScriptState').includes('Edited'));
    responses['/api/mosh/install-script'] = {
      success: true,
      install_script: moshEditor.value,
      default_install_script: '#!/bin/bash\necho default-mosh\n',
      is_custom: true
    };
    await window.saveCustomMoshScript();
    const saveMoshCall = calls.filter(call => call.path === '/api/mosh/install-script' && call.options && call.options.method === 'POST').pop();
    check('saving custom Mosh script posts script to /api/mosh/install-script',
      !!saveMoshCall &&
      JSON.parse(saveMoshCall.options.body).script.includes('# édité') &&
      text('moshScriptState').includes('Custom saved script'));
    responses['/api/session/terminal'] = { success: true, terminal: 88, cols: 80, rows: 24 };
    await window.installMoshOnServer();
    const editedMoshInput = JSON.parse(calls.filter(call => call.path === '/api/terminal/input').pop()!.options.body);
    const editedMoshCmd = Buffer.from(editedMoshInput.data, 'base64').toString();
    const editedMoshB64 = (editedMoshCmd.match(/printf %s '([^']+)' \| base64 -d \| bash/) || [])[1] || '';
    check('installing edited Mosh script executes the exact UTF-8 edited script',
      Buffer.from(editedMoshB64, 'base64').toString('utf8') === '#!/bin/bash\n# édité\nsudo apt-get install -y mosh\n');
    window.closeTerminal();
    responses['/api/mosh/install-script'] = {
      success: true,
      install_script: '#!/bin/bash\necho default-mosh\n',
      default_install_script: '#!/bin/bash\necho default-mosh\n',
      is_custom: false
    };
    await window.resetCustomMoshScript();
    const resetMoshCall = calls.filter(call => call.path === '/api/mosh/install-script' && call.options && call.options.method === 'POST').pop();
    check('resetting custom Mosh script posts reset and restores default script',
      !!resetMoshCall &&
      JSON.parse(resetMoshCall.options.body).reset === true &&
      moshEditor.value === '#!/bin/bash\necho default-mosh\n');
    delete responses['/api/mosh/install-script'];

    // 2. Remote Desktop (RDP) inline edit + /api/desktop/install script forwarding + Load/Save/Reset.
    responses['/api/desktop/check'] = {
      success: true, checked: true, available: false, via_ssh: true, can_install: true,
      kind: 'rdp', host: '127.0.0.1', port: 3389,
      install_script: '#!/bin/bash\necho default-rdp\n',
      default_install_script: '#!/bin/bash\necho default-rdp\n',
      is_custom: false,
      reason: 'RDP not listening'
    };
    responses['/api/desktop/install'] = {
      success: true, host: '127.0.0.1', kind: 'rdp', package: 'xrdp',
      exit_code: 0, stdout: 'ok', stderr: '', now_available: true,
      install_script: '#!/bin/bash\necho custom-inline-rdp\n', message: 'Installed'
    };
    window.openRemoteDesktop();
    doc.getElementById('remoteDesktopKind').value = 'rdp';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 40));
    const rdEditor = doc.getElementById('remoteDesktopScript');
    rdEditor.value = '#!/bin/bash\necho custom-inline-rdp\n';
    rdEditor.dispatchEvent(new window.Event('input', { bubbles: true }));
    responses['/api/desktop/check'] = {
      success: true, checked: true, available: true, via_ssh: true, can_install: false,
      kind: 'rdp', host: '127.0.0.1', port: 3389,
      install_script: '#!/bin/bash\necho default-rdp\n',
      default_install_script: '#!/bin/bash\necho default-rdp\n',
      is_custom: false,
      reason: ''
    };
    await window.installRemoteDesktop();
    const rdpInstallCall = calls.filter(call => call.path === '/api/desktop/install').pop();
    check('installing edited RDP script forwards edited script in /api/desktop/install',
      !!rdpInstallCall &&
      JSON.parse(rdpInstallCall.options.body).script === '#!/bin/bash\necho custom-inline-rdp\n');
    responses['/api/desktop/install-script'] = {
      success: true, kind: 'rdp', target: 'rdp',
      install_script: '#!/bin/bash\necho loaded-rdp\n',
      default_install_script: '#!/bin/bash\necho default-rdp\n',
      is_custom: false
    };
    await window.loadRemoteDesktopScriptForEdit();
    check('Load script button populates Remote Desktop script editor even when already installed',
      rdEditor.value === '#!/bin/bash\necho loaded-rdp\n');
    rdEditor.value = '#!/bin/bash\necho saved-rdp\n';
    rdEditor.dispatchEvent(new window.Event('input', { bubbles: true }));
    responses['/api/desktop/install-script'] = {
      success: true, kind: 'rdp', target: 'rdp',
      install_script: '#!/bin/bash\necho saved-rdp\n',
      default_install_script: '#!/bin/bash\necho default-rdp\n',
      is_custom: true
    };
    await window.saveCustomRemoteDesktopScript();
    const saveRdpCall = calls.filter(call => call.path === '/api/desktop/install-script' && call.options && call.options.method === 'POST').pop();
    check('Save custom script in Remote Desktop posts target and script',
      !!saveRdpCall &&
      JSON.parse(saveRdpCall.options.body).kind === 'rdp' &&
      JSON.parse(saveRdpCall.options.body).script === '#!/bin/bash\necho saved-rdp\n');

    // 3. Edited X2Go script runs exact edited script in SSH terminal.
    responses['/api/desktop/check'] = {
      success: true, checked: true, available: false, via_ssh: true, can_install: true,
      kind: 'x2go', host: '127.0.0.1', port: 2222,
      desktop_checked: true, desktop: 'XFCE',
      install_script: '#!/bin/bash\necho default-x2go\n',
      default_install_script: '#!/bin/bash\necho default-x2go\n',
      reason: 'x2goserver missing'
    };
    doc.getElementById('remoteDesktopKind').value = 'x2go';
    window.remoteDesktopKindChanged();
    await new Promise(resolve => setTimeout(resolve, 40));
    rdEditor.value = '#!/bin/bash\necho edited-x2go-custom\n';
    rdEditor.dispatchEvent(new window.Event('input', { bubbles: true }));
    await window.installRemoteDesktop();
    const x2goEditedInput = JSON.parse(calls.filter(call => call.path === '/api/terminal/input').pop()!.options.body);
    const x2goEditedCmd = Buffer.from(x2goEditedInput.data, 'base64').toString();
    const x2goEditedB64 = (x2goEditedCmd.match(/printf %s '([^']+)' \| base64 -d \| bash/) || [])[1] || '';
    check('installing edited X2Go script executes the edited script instead of reverting to default',
      Buffer.from(x2goEditedB64, 'base64').toString('utf8') === '#!/bin/bash\necho edited-x2go-custom\n');
    window.closeTerminal();
    window.closeModal('remoteDesktopModal');
    delete responses['/api/desktop/install'];
    delete responses['/api/desktop/install-script'];

    // 4. Preferences modal customizable installer scripts editor.
    responses['/api/mosh/install-script'] = {
      success: true,
      install_script: '#!/bin/bash\necho pref-default-mosh\n',
      default_install_script: '#!/bin/bash\necho pref-default-mosh\n',
      is_custom: false
    };
    responses['/api/desktop/install-script'] = {
      success: true, kind: 'x2go_xfce', target: 'x2go_xfce',
      install_script: '#!/bin/bash\necho pref-default-xfce\n',
      default_install_script: '#!/bin/bash\necho pref-default-xfce\n',
      is_custom: false
    };
    await window.openPreferences();
    check('opening Preferences loads selected installer script target',
      doc.getElementById('prefInstallScriptEditor').value === '#!/bin/bash\necho pref-default-mosh\n');
    doc.getElementById('prefInstallScriptTarget').value = 'x2go_xfce';
    await window.loadPrefInstallScriptTarget();
    check('switching Preferences installer target loads that target script',
      doc.getElementById('prefInstallScriptEditor').value === '#!/bin/bash\necho pref-default-xfce\n');
    const prefInstallScriptEditor = doc.getElementById('prefInstallScriptEditor');
    prefInstallScriptEditor.value = '#!/bin/bash\necho pref-custom-xfce\n';
    prefInstallScriptEditor.dispatchEvent(new window.Event('input', { bubbles: true }));
    responses['/api/desktop/install-script'] = {
      success: true, kind: 'x2go_xfce', target: 'x2go_xfce',
      install_script: '#!/bin/bash\necho pref-custom-xfce\n',
      default_install_script: '#!/bin/bash\necho pref-default-xfce\n',
      is_custom: true
    };
    await window.savePrefInstallScript();
    const prefSaveCall = calls.filter(call => call.path === '/api/desktop/install-script' && call.options && call.options.method === 'POST').pop();
    check('saving custom script in Preferences posts target and script',
      !!prefSaveCall &&
      JSON.parse(prefSaveCall.options.body).kind === 'x2go_xfce' &&
      JSON.parse(prefSaveCall.options.body).script === '#!/bin/bash\necho pref-custom-xfce\n');
    responses['/api/desktop/install-script'] = {
      success: true, kind: 'x2go_xfce', target: 'x2go_xfce',
      install_script: '#!/bin/bash\necho pref-default-xfce\n',
      default_install_script: '#!/bin/bash\necho pref-default-xfce\n',
      is_custom: false
    };
    await window.resetPrefInstallScript();
    const prefResetCall = calls.filter(call => call.path === '/api/desktop/install-script' && call.options && call.options.method === 'POST').pop();
    check('resetting custom script in Preferences posts reset and restores default',
      !!prefResetCall &&
      JSON.parse(prefResetCall.options.body).reset === true &&
      doc.getElementById('prefInstallScriptEditor').value === '#!/bin/bash\necho pref-default-xfce\n');
    window.closeModal('preferencesModal');
    delete responses['/api/mosh/install-script'];
    delete responses['/api/desktop/install-script'];
    internals.invoke = prevInvokeForScripts;
  }

};

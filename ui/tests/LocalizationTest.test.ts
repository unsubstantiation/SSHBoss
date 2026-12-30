/* Real-page English/Spanish/French/Japanese/Simplified-Chinese/Ukrainian/Korean/Thai/Hindi localization workflows, with a fake backend. */
import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { JSDOM, VirtualConsole } from 'jsdom';
import { pageDocument } from './support/page.ts';
import { builtPageHtml } from './support/builtPage.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const html = builtPageHtml(path.join(__dirname, '../dist'));
const pause = () => new Promise(resolve => setTimeout(resolve, 30));
let checks = 0;
function check(message: string, value: unknown) { assert.ok(value, message); checks++; }

/** Where the page can learn the language: a saved choice, the server's or the browser's. */
interface PageLanguage {
  saved?: string;
  server?: string;
  browsers?: string[];
  blocked?: boolean;
}
interface Envelope { path?: string; method?: string; body?: object }

async function page({ saved, server, browsers = ['en-US'], blocked = false }: PageLanguage = {}) {
  const calls: { url?: string; options: { method: string; body?: string } }[] = [];
  const errors: Error[] = [], prompts: (string | undefined)[] = [];
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', error => errors.push(error));
  const dom = new JSDOM(html, {
    url: 'http://localhost:8080/', runScripts: 'dangerously', virtualConsole,
    beforeParse(window) {

      // CodeMirror measures text with Range rects and schedules with rAF;
      // jsdom has neither (pretendToBeVisual below only adds rAF). Zero
      // rects are fine headless: nothing depends on the measurements.
      if (typeof window.requestAnimationFrame !== 'function') {
        window.requestAnimationFrame = callback => window.setTimeout(callback, 0);
        window.cancelAnimationFrame = id => window.clearTimeout(id);
      }
      if (window.Range && typeof window.Range.prototype.getClientRects !== 'function') {
        const emptyRect = { x: 0, y: 0, left: 0, top: 0, right: 0, bottom: 0,
          width: 0, height: 0, toJSON: () => ({}) };
        window.Range.prototype.getBoundingClientRect = () => emptyRect;
        window.Range.prototype.getClientRects = () => ({
          length: 0,
          item: () => null,
          [Symbol.iterator]: [][Symbol.iterator],
        });
      }
      window.SSHBOSS_LANGUAGE = server;
      Object.defineProperty(window.navigator, 'languages', {value: browsers});
      if (saved) window.localStorage.setItem('sshboss-language', saved);
      if (blocked) Object.defineProperty(window, 'localStorage', {get() { throw new Error('disabled'); }});
      window.setInterval = () => 1;
      window.prompt = question => { prompts.push(question); return 'new name {path} %n.txt'; };
      window.confirm = question => { prompts.push(question); return false; };
      // One backend: the native shell's IPC. `fetch` must never be used.
      window.fetch = async () => {
        throw new Error('the page must not use fetch(): there is no HTTP host');
      };
      window.__TAURI_INTERNALS__ = {
        invoke: async (_cmd: string, args: { envelope?: Envelope }) => bridge(args.envelope),
      };
      const bridge = async (envelope: Envelope = {}) => {
        const url = envelope.path;
        const method = String(envelope.method || 'GET').toUpperCase();
        const options: { method: string; body?: string } = { method };
        if (envelope.body && Object.keys(envelope.body).length) {
          options.body = JSON.stringify(envelope.body);
        }
        calls.push({ url, options });
        let data: object = {success: true};
        if (url === '/api/vault/status') data = {success: true, vault: 'unlocked'};
        if (url === '/api/status') data = {tabs: [{id: 1, name: 'Delete', connected: true,
          session: {hostkey: 'SHA256:abc'}, remote_dir: '/Remote', local_dir: '/Local'}], active_tab: 1};
        if (String(url).startsWith('/api/local/list')) data = {success: true, path: '/Local', entries: [
          {name: 'Delete', size: 12, is_dir: false, permissions: '-rw-r--r--'}]};
        if (String(url).startsWith('/api/remote/list')) data = {success: true, path: '/Remote', entries: [
          {name: 'Save', size: 12, is_dir: false, permissions: '-rw-r--r--'}]};
        if (url === '/api/transfers') data = {transfers: [{id: 1, direction: 'upload', status: 'Queued',
          source: '/Local/Delete', destination: '/Remote/Delete'}]};
        if (url === '/api/sessions') data = {sessions: []};
        if (url === '/api/vault/keys') data = {success: true, keys: []};
        if (String(url).startsWith('/api/remote/edit')) data = {success: true, content: 'Delete <script> %n {path}',
          info: {mtime: 42, size: 12}};
        if (url === '/api/remote/save') data = {success: true, info: {mtime: 43}};
        if (url === '/api/sync/preview') data = {success: true, plan: {summary: {upload: 1}, items: [
          {action: 'upload', path: '/Remote/Delete', reason: 'the sizes differ'}]}};
        return {status: 200, payload: data};
      };
    }
  });
  await pause();
  return {dom, window: dom.window, calls, errors, prompts};
}

async function run() {
  for (const options of [
    {saved: 'es'}, {browsers: ['eo', 'es-MX']}, {server: 'es'},
    {saved: 'es', server: 'en'}, {saved: 'es', blocked: true, server: 'es'}
  ]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Spanish selected', doc.documentElement.lang === 'es');
      check('translated title', doc.querySelector('title').textContent.includes('Transferencia segura'));
      check('translated ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'Panel local');
      check('translated menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === 'Nueva sesión');
      check('vault gate static text is translated after parsing',
        doc.querySelector('#vaultGateTitle').textContent === 'Desbloquear el almacén de SSHBoss' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'Contraseña del almacén' &&
        doc.querySelector('label[for="vaultPasswordConfirm"]').textContent === 'Confirmar contraseña del almacén');
      w.openFullBackup(); await pause();
      check('backup session selection is translated', doc.querySelector('#backupSessionList').textContent.includes('No hay sesiones guardadas para exportar.'));
      w.closeFullBackup();
      check('session names remain literal', doc.querySelector('#statusBadge').textContent === 'Conectado: Delete');
      check('filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('filenames not translated', !doc.querySelector('#localFileList').textContent.includes('Eliminar'));
      check('translated transfer type', doc.querySelector('#queueList').textContent.includes('subir'));
      check('translated task status', doc.querySelector('#queueList').textContent.includes('En cola'));
      check('Spanish display decimals', w.formatBytes(1536) === '1,5 KB');
      check('singular', w.tn('{count} match', '{count} matches', 1) === '1 coincidencia');
      check('zero plural', w.tn('{count} match', '{count} matches', 0) === '0 coincidencias');
      check('plural', w.tn('{count} match', '{count} matches', 2) === '2 coincidencias');
      check('single-pass literal interpolation', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $& %n <img>'}) ===
        'Línea 1: {line} $& %n <img>');
      w.showHostKeyChallenge({host: 'host {port}', port: 22, fingerprint: 'SHA256:<img onerror=boom>'});
      check('security warning translated', doc.querySelector('#hostKeyQuestion').textContent.includes('Conéctese solo si la huella'));
      check('fingerprint exact', doc.querySelector('#hostKeyFingerprint').textContent === 'SHA256:<img onerror=boom>');
      check('fingerprint never becomes markup', !doc.querySelector('#hostKeyFingerprint img'));
      await w.openEditor('/Remote/Save', 'remote', false);
      check('translated editor', doc.querySelector('#editorTitle').textContent === 'Editando /Remote/Save');
      check('file content unchanged', w.getEditorValue() === 'Delete <script> %n {path}');
      w.setEditorValue('New {path}');
      w.markDirty();
      check('dirty editor translated', doc.querySelector('#editorStatus').textContent === 'Modificado - sin guardar');
      await w.saveEditorFile();
      const save = p.calls.find(call => call.url === '/api/remote/save');
      check('save bytes unchanged', JSON.parse(save!.options.body!).content === 'New {path}');
      w.openSynchronize();
      await w.previewSynchronization();
      check('translated sync summary', doc.querySelector('#syncSummary').textContent.includes('1 por subir'));
      check('sync paths unchanged', doc.querySelector('#syncPreview').textContent.includes('/Remote/Delete'));
      w.eval("state.local.selection.add('Delete')");
      await w.transfer('upload');
      const transfer = p.calls.find(call => call.url === '/api/transfer/upload');
      check('API selections unchanged', JSON.parse(transfer!.options.body!).names[0] === 'Delete');
      check('API call went through the native bridge', transfer!.options.method === 'POST');
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'fr'}, {browsers: ['fr-CA', 'en']}, {server: 'fr'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('French selected', doc.documentElement.lang === 'fr');
      check('French title', doc.querySelector('title').textContent.includes('Transfert de fichiers sécurisé'));
      check('French ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'Panneau local');
      check('French menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === 'Nouvelle session');
      check('French vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'Déverrouiller le coffre SSHBoss' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'Mot de passe du coffre');
      check('French no-break space before a colon',
        doc.querySelector('#statusBadge').textContent === 'Connecté\u00a0: Delete');
      check('French transfer type and status', doc.querySelector('#queueList').textContent.includes('envoyer') &&
        doc.querySelector('#queueList').textContent.includes('En attente'));
      check('French display decimals', w.formatBytes(1536) === '1,5 KB');
      check('French zero is singular', w.tn('{count} match', '{count} matches', 0) === '0 résultat');
      check('French singular', w.tn('{count} match', '{count} matches', 1) === '1 résultat');
      check('French plural', w.tn('{count} match', '{count} matches', 2) === '2 résultats');
      check('French interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        'Ligne 1\u00a0: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('French editor title', doc.querySelector('#editorTitle').textContent === 'Édition /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('French sync summary', doc.querySelector('#syncSummary').textContent.includes('1 à envoyer'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'ja'}, {browsers: ['ja-JP', 'en']}, {server: 'ja'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Japanese selected', doc.documentElement.lang === 'ja');
      check('Japanese title', doc.querySelector('title').textContent.includes('安全なファイル転送'));
      check('Japanese ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'ローカルパネル');
      check('Japanese menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === '新しいセッション');
      check('Japanese vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'SSHBoss ボルトのロックを解除' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'ボルトパスワード');
      check('Japanese filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Japanese transfer type and status', doc.querySelector('#queueList').textContent.includes('アップロード') &&
        doc.querySelector('#queueList').textContent.includes('キューに入りました'));
      check('Japanese display decimals', w.formatBytes(1536) === '1.5 KB');
      check('Japanese zero form', w.tn('{count} match', '{count} matches', 0) === '0 件の一致');
      check('Japanese singular form', w.tn('{count} match', '{count} matches', 1) === '1 件の一致');
      check('Japanese plural form', w.tn('{count} match', '{count} matches', 2) === '2 件の一致');
      check('Japanese interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        '1 行目: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Japanese editor title', doc.querySelector('#editorTitle').textContent === '編集中 /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Japanese sync summary', doc.querySelector('#syncSummary').textContent.includes('アップロード 1 件'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'zh'}, {browsers: ['zh-CN', 'en']}, {server: 'zh'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Simplified Chinese selected', doc.documentElement.lang === 'zh');
      check('Simplified Chinese title', doc.querySelector('title').textContent.includes('安全文件传输'));
      check('Simplified Chinese ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === '本地面板');
      check('Simplified Chinese menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === '新建会话');
      check('Simplified Chinese vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === '解锁 SSHBoss 保管库' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === '保管库密码');
      check('Simplified Chinese filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Simplified Chinese transfer type and status', doc.querySelector('#queueList').textContent.includes('上传') &&
        doc.querySelector('#queueList').textContent.includes('排队中'));
      check('Simplified Chinese display decimals', w.formatBytes(1536) === '1.5 KB');
      check('Simplified Chinese zero form', w.tn('{count} match', '{count} matches', 0) === '0 个匹配');
      check('Simplified Chinese singular form', w.tn('{count} match', '{count} matches', 1) === '1 个匹配');
      check('Simplified Chinese plural form', w.tn('{count} match', '{count} matches', 2) === '2 个匹配');
      check('Simplified Chinese interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        '第 1 行：{line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Simplified Chinese editor title', doc.querySelector('#editorTitle').textContent === '正在编辑 /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Simplified Chinese sync summary', doc.querySelector('#syncSummary').textContent.includes('待上传 1 项'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'uk'}, {browsers: ['uk-UA', 'en']}, {server: 'uk'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Ukrainian selected', doc.documentElement.lang === 'uk');
      check('Ukrainian title', doc.querySelector('title').textContent.includes('безпечне передавання файлів'));
      check('Ukrainian ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'Локальна панель');
      check('Ukrainian menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === 'Новий сеанс');
      check('Ukrainian vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'Розблокувати сховище SSHBoss' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'Пароль сховища');
      check('Ukrainian filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Ukrainian transfer type and status', doc.querySelector('#queueList').textContent.includes('відправити') &&
        doc.querySelector('#queueList').textContent.includes('У черзі'));
      check('Ukrainian display decimals', w.formatBytes(1536) === '1,5 KB');
      check('Ukrainian zero form', w.tn('{count} match', '{count} matches', 0) === 'Збігів: 0');
      check('Ukrainian singular form', w.tn('{count} match', '{count} matches', 1) === 'Збігів: 1');
      check('Ukrainian plural form', w.tn('{count} match', '{count} matches', 2) === 'Збігів: 2');
      check('Ukrainian interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        'Рядок 1: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Ukrainian editor title', doc.querySelector('#editorTitle').textContent === 'Редагування /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Ukrainian sync summary', doc.querySelector('#syncSummary').textContent.includes('До відправлення: 1'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'ko'}, {browsers: ['ko-KR', 'en']}, {server: 'ko'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Korean selected', doc.documentElement.lang === 'ko');
      check('Korean title', doc.querySelector('title').textContent.includes('안전한 파일 전송'));
      check('Korean ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === '로컬 패널');
      check('Korean menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === '새 세션');
      check('Korean vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'SSHBoss 보관함 잠금 해제' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === '보관함 비밀번호');
      check('Korean filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Korean transfer type and status', doc.querySelector('#queueList').textContent.includes('업로드') &&
        doc.querySelector('#queueList').textContent.includes('대기 중'));
      check('Korean display decimals', w.formatBytes(1536) === '1.5 KB');
      check('Korean zero form', w.tn('{count} match', '{count} matches', 0) === '일치 0개');
      check('Korean singular form', w.tn('{count} match', '{count} matches', 1) === '일치 1개');
      check('Korean plural form', w.tn('{count} match', '{count} matches', 2) === '일치 2개');
      check('Korean interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        '행 1: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Korean editor title', doc.querySelector('#editorTitle').textContent === '편집 중 /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Korean sync summary', doc.querySelector('#syncSummary').textContent.includes('업로드 1개'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'th'}, {browsers: ['th-TH', 'en']}, {server: 'th'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Thai selected', doc.documentElement.lang === 'th');
      check('Thai title', doc.querySelector('title').textContent.includes('การถ่ายโอนไฟล์อย่างปลอดภัย'));
      check('Thai ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'แผงในเครื่อง');
      check('Thai menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === 'เซสชันใหม่');
      check('Thai vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'ปลดล็อกห้องนิรภัย SSHBoss' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'รหัสผ่านห้องนิรภัย');
      check('Thai filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Thai transfer type and status', doc.querySelector('#queueList').textContent.includes('อัปโหลด') &&
        doc.querySelector('#queueList').textContent.includes('อยู่ในคิว'));
      check('Thai display decimals', w.formatBytes(1536) === '1.5 KB');
      check('Thai zero form', w.tn('{count} match', '{count} matches', 0) === 'ตรงกัน 0 รายการ');
      check('Thai singular form', w.tn('{count} match', '{count} matches', 1) === 'ตรงกัน 1 รายการ');
      check('Thai plural form', w.tn('{count} match', '{count} matches', 2) === 'ตรงกัน 2 รายการ');
      check('Thai interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        'บรรทัด 1: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Thai editor title', doc.querySelector('#editorTitle').textContent === 'กำลังแก้ไข /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Thai sync summary', doc.querySelector('#syncSummary').textContent.includes('อัปโหลด 1 รายการ'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'hi'}, {browsers: ['hi-IN', 'en']}, {server: 'hi'}]) {
    const p = await page(options), w = p.window, doc = pageDocument(p.dom);
    try {
      check('Hindi selected', doc.documentElement.lang === 'hi');
      check('Hindi title', doc.querySelector('title').textContent.includes('सुरक्षित फ़ाइल ट्रांसफ़र'));
      check('Hindi ARIA', doc.querySelector('#localPane').getAttribute('aria-label') === 'स्थानीय पैनल');
      check('Hindi menu', doc.querySelector('[data-menu-action="new-session"]').textContent.replace('Ctrl+N', '').trim() === 'नया सेशन');
      check('Hindi vault gate labels',
        doc.querySelector('#vaultGateTitle').textContent === 'SSHBoss वॉल्ट अनलॉक करें' &&
        doc.querySelector('label[for="vaultPassword"]').textContent === 'वॉल्ट पासवर्ड');
      check('Hindi filenames remain literal', doc.querySelector('#localFileList').textContent.includes('Delete'));
      check('Hindi transfer type and status', doc.querySelector('#queueList').textContent.includes('अपलोड') &&
        doc.querySelector('#queueList').textContent.includes('कतार में'));
      check('Hindi display decimals', w.formatBytes(1536) === '1.5 KB');
      check('Hindi zero form', w.tn('{count} match', '{count} matches', 0) === '0 मेल');
      check('Hindi singular form', w.tn('{count} match', '{count} matches', 1) === '1 मेल');
      check('Hindi plural form', w.tn('{count} match', '{count} matches', 2) === '2 मेल');
      check('Hindi interpolation stays literal', w.t('Line {line}: {snippet}', {line: 1, snippet: '{line} $&'}) ===
        'पंक्ति 1: {line} $&');
      await w.openEditor('/Remote/Save', 'remote', false);
      check('Hindi editor title', doc.querySelector('#editorTitle').textContent === 'संपादन हो रहा है /Remote/Save');
      w.openSynchronize();
      await w.previewSynchronization();
      check('Hindi sync summary', doc.querySelector('#syncSummary').textContent.includes('1 अपलोड के लिए'));
      check(String(p.errors), p.errors.length === 0);
    } finally { await pause(); p.dom.window.close(); }
  }
  for (const options of [{saved: 'en', server: 'es'}, {browsers: ['xx']}, {server: 'en', browsers: ['es']}]) {
    const p = await page(options);
    try { check('English preference/fallback', p.window.document.documentElement.lang === 'en'); }
    finally {p.dom.window.close();}
  }
  const p = await page({saved: 'es'});
  try {
    p.window.eval('state.editor.dirty = true');
    p.window.changeLanguage('en');
    check('unsaved editor prevents language reload', p.window.localStorage.getItem('sshboss-language') === 'es');
    check('localized unsaved-change confirmation', p.prompts.some(x => x?.includes('sin guardar')));
  } finally {p.dom.window.close();}
  console.log(`${checks} localization checks passed`);
  console.log('evidence: suite=gui-localization platform=linux ran=1 skipped=0 failed=0');
}
test('GUI localization workflows (es, fr, ja, zh, uk, ko, th, hi, en)', async () => {
  try {
    await run();
  } catch (error) {
    console.log('evidence: suite=gui-localization platform=linux ran=1 skipped=0 failed=1');
    throw error;
  }
});

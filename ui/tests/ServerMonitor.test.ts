import assert from 'node:assert/strict';
import test from 'node:test';
import { JSDOM } from 'jsdom';
import { ServerMonitor } from '#core';
import type {
  MonitorCustomMetric, MonitorSample, MonitorSettingsDocument, MonitorSiteCandidate, MonitorSnapshot,
  MonitorTabCandidate, ServerMonitorOptions,
} from '#core';
import { pageDocument } from './support/page.ts';
import type { PageElement } from './support/page.ts';

const dom = new JSDOM('<!doctype html><main id="monitor"></main>');
const doc = pageDocument(dom);
const snapshot: MonitorSnapshot = {
  hostname: 'worker', primary_ip: '10.0.0.2', uptime_seconds: 123, load_average: [0.1, 0.2, 0.3],
  cpu: { model: '<img src=x onerror=alert(1)>', logical_count: 2, percent: 42,
    cores: [{ socket: 0, core: 0, threads: [{ id: 0, percent: 40 }, { id: 1, percent: 44 }] }] },
  memory: { total_bytes: 1024, used_bytes: 512, available_bytes: 512, percent: 50 },
  disks: [{ device: '/dev/sda1', mount: '/data', total_bytes: 1000, used_bytes: 250, available_bytes: 750, percent: 25 }],
  disk_max_percent: 25,
  gpus: [{ index: 0, vendor: 'NVIDIA', name: 'Test GPU', percent: 60, memory_used_bytes: 1024, memory_total_bytes: 4096,
    vram_percent: 25, power_watts: 80, power_limit_watts: 200, temperature_c: 55, temperature_limit_c: 90,
    thermal_fill_percent: 16.2962962963, temperature_sensor: 'Hotspot', driver: '550',
    pcie_generation: 4, pcie_width: 16, pcie_quality_percent: 88 }],
  gpu_mean_percent: 60,
  gpu_total_power_watts: 80,
  cuda_version: '12.4', warnings: [],
};
const sample = (tab: number, status: MonitorSample['status'] = 'ok', error = ''): MonitorSample => ({
  tab, name: `server-${tab}`, host: '10.0.0.2', port: 22, protocol: 'sftp', status,
  sampled_at: Date.now(), latency_ms: 12, error, snapshot: status === 'ok' ? structuredClone(snapshot) : null,
  stale_snapshot: status === 'ok' ? null : structuredClone(snapshot),
  last_good_sampled_at: Date.now(),
  sparklines: { cpu: '0.0,27.7 400.0,27.7', 'custom:users': '0.0,24.0 400.0,24.0' },
});
/** The fake service: replies are plain JSON, and the monitor picks the type it expects. */
interface FakeTransport {
  get(path: string): Promise<any>;
  post(path: string, body?: any): Promise<any>;
}
function setup(overrides: { transport?: Partial<FakeTransport>; options?: Partial<ServerMonitorOptions> } = {}) {
  const root = doc.createElement('div') as HTMLElement as PageElement; doc.body.append(root);
  const calls: [method: string, path: string, body?: any][] = []; const errors: string[] = []; const terminals: number[] = [];
  let closed = 0; let connected = 0;
  const transport: FakeTransport = {
    async get(path) { calls.push(['GET', path]); if (path === '/api/monitor/settings') return { success: true, document: { version: 1, hosts: {}, settings: { interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10, outage_threshold: 3, notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10 } } }; return { success: true, max_hosts: 32, default_interval: 5, default_timeout: 10,
      tabs: [{ tab: 1, name: 'server-1', host: '10.0.0.2', port: 22, protocol: 'sftp', site: null },
        { tab: 2, name: 'server-2', host: '10.0.0.3', port: 22, protocol: 'ssh', site: 'saved' }],
      sites: [{ name: 'saved', host: '10.0.0.4', port: 22, protocol: 'ssh' }] }; },
    async post(path, body) { calls.push(['POST', path, body]); return { success: true, samples: body.tabs.map((id: number) => sample(id)) }; },
    ...overrides.transport,
  };
  const monitor = new ServerMonitor({ root, transport,
    connectSite: async () => { connected++; return 2; },
    openTerminal: id => { terminals.push(id); },
    onClose: () => { closed++; }, onError: message => errors.push(message), ...overrides.options });
  return { monitor, root, calls, errors, terminals, closed: () => closed, connected: () => connected };
}
const flush = () => new Promise(resolve => setImmediate(resolve));
const button = (root: PageElement, text: string) => [...root.querySelectorAll('button')].find(node => node.textContent === text)!;

test('selection opens normal tabs, polls once at a time, and keeps remote names as text', async () => {
  const s = setup();
  await s.monitor.open();
  assert.equal(s.root.querySelectorAll('.monitor-picker-item').length, 3);
  s.root.querySelector('input[type=checkbox]').click();
  button(s.root, 'Monitor selected servers').click();
  await flush(); await flush();
  assert.deepEqual(s.monitor.selectedHosts, [1]);
  assert.ok(s.calls.some(call => call[1] === '/api/monitor/sample' && call[2].tabs.join() === '1'));
  assert.equal(s.root.querySelectorAll('img').length, 0);
  assert.ok(s.root.textContent.includes('<img src=x onerror=alert(1)>'));
  const meters = [...s.root.querySelectorAll('[role=meter]')];
  assert.ok(meters.some(meter => meter.getAttribute('aria-valuenow') === '42'));
  assert.ok(s.root.querySelector('.monitor-metrics .monitor-metric-cpu [role=meter]'));
  assert.equal(s.root.querySelector('.monitor-card-header .monitor-badge').textContent, 'Live');
  assert.equal(s.root.querySelector('.monitor-status').dataset.state, 'active');
  s.monitor.dispose();
});

test('saved sites use the injected host-key-aware connection callback', async () => {
  const s = setup(); await s.monitor.open();
  s.root.querySelectorAll('.monitor-picker-item input')[2].click();
  button(s.root, 'Monitor selected servers').click();
  await flush(); await flush();
  assert.equal(s.connected(), 1);
  assert.deepEqual(s.monitor.selectedHosts, [2]);
  s.monitor.dispose();
});

test('a failed host keeps its last good values visibly stale without hiding healthy hosts', async () => {
  let fail = false;
  const s = setup({ transport: { async post(_path, body) {
    return { success: true, samples: body.tabs.map((id: number) => fail && id === 1 ? sample(id, 'error', 'SSH channel closed') : sample(id)) };
  } } });
  await s.monitor.open();
  s.root.querySelectorAll('.monitor-picker-item input')[0].click();
  s.root.querySelectorAll('.monitor-picker-item input')[1].click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  fail = true; await s.monitor.refresh();
  const cards = [...s.root.querySelectorAll('.monitor-card')];
  assert.equal(cards.length, 2);
  assert.ok(cards[0].classList.contains('monitor-stale'));
  assert.equal(s.root.querySelector('.monitor-status').dataset.state, 'warning');
  assert.ok(cards[0].textContent.includes('Last successful sample'));
  assert.ok(cards[0].textContent.includes('42.0%'));
  assert.ok(!cards[1].classList.contains('monitor-stale'));
  s.monitor.dispose();
});

test('pause/resume during an in-flight request cannot strand or overlap polling', async () => {
  let release!: () => void; let posts = 0;
  const s = setup({ transport: { async post() { posts++; await new Promise<void>(resolve => { release = resolve; }); return { success: true, samples: [sample(1)] }; } } });
  await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.equal(posts, 1);
  const pending = s.monitor.refresh();
  s.monitor.pause(); s.monitor.resume();
  release(); await pending; await new Promise(resolve => setTimeout(resolve, 10)); await flush();
  assert.ok(posts >= 2);
  assert.equal(s.monitor.isPaused, false);
  s.monitor.pause(); const count = posts; await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(posts, count);
  s.monitor.dispose();
});

test('detail, compact GPUs, keyboard navigation and terminal pause/resume share one selection', async () => {
  const s = setup(); await s.monitor.open();
  s.root.querySelectorAll('.monitor-picker-item input')[0].click();
  s.root.querySelectorAll('.monitor-picker-item input')[1].click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  const key = (k: string) => s.monitor.handleKey(new dom.window.KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true }));
  assert.equal(key('n'), true); assert.equal(s.monitor.currentHost, 2);
  assert.equal(s.root.querySelectorAll('.monitor-card').length, 1);
  assert.ok(s.root.textContent.includes('CPU cores'));
  key('m'); assert.ok(s.root.querySelector('.monitor-gpu-compact'));
  key('s'); assert.deepEqual(s.terminals, [2]); assert.equal(s.monitor.isPaused, true);
  s.monitor.resume(); assert.equal(s.monitor.isPaused, false);
  key('t'); assert.equal(s.root.querySelectorAll('.monitor-card').length, 2);
  key('q'); assert.equal(s.monitor.isOpen, false); assert.equal(s.closed(), 1);
  assert.deepEqual(s.monitor.selectedHosts, [1, 2]);
  s.monitor.dispose();
});

test('closing stops future polling but preserves selection for reopening', async () => {
  const s = setup(); await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  s.monitor.close(); const before = s.calls.filter(call => call[1] === '/api/monitor/sample').length;
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(s.calls.filter(call => call[1] === '/api/monitor/sample').length, before);
  await s.monitor.open(); await flush();
  assert.deepEqual(s.monitor.selectedHosts, [1]);
  s.monitor.dispose();
});

test('persisted settings, outage notices, beeps and recovery use the shared component', async () => {
  const notices: [message: string, tone: string][] = []; let beeps = 0; let phase = 0;
  let postedSettings: MonitorSettingsDocument | undefined;
  const document: MonitorSettingsDocument = { version: 1, settings: { interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10,
    outage_threshold: 1, notify_on_outage: true, beep_on_outage: true, beep_cooldown_secs: 0 }, hosts: {} };
  const s = setup({
    transport: {
      async get(path) {
        if (path === '/api/monitor/settings') return { success: true, document };
        return { success: true, max_hosts: 32, tabs: [{ tab: 1, name: 'server-1', host: '10.0.0.2', port: 22, protocol: 'ssh', site: null, key: 'ssh:10.0.0.2:22' }], sites: [] };
      },
      async post(path, body) {
        if (path === '/api/monitor/settings') { postedSettings = body; return { success: true, document: body }; }
        const base = sample(1, phase === 0 ? 'error' : 'ok', phase === 0 ? 'SSH channel closed' : '');
        return { success: true, samples: [{ ...base, key: 'ssh:10.0.0.2:22',
          outage: phase === 0, outage_started: phase === 0, recovered: phase === 1,
          outage_since_ms: phase === 0 ? Date.now() - 61000 : null,
          outage_duration_text: phase === 0 ? '1m 1s' : null,
          notice_tone: phase === 0 ? 'warn' : 'success',
          should_beep: phase === 0,
          consecutive_failures: phase === 0 ? 1 : 0 }] };
      },
    },
    options: { onNotice: (message, tone) => notices.push([message, tone]), playAlert: () => { beeps++; } },
  });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click();
  await flush(); await flush();
  assert.ok(s.root.querySelector('.monitor-outage'));
  assert.equal(s.root.querySelector('.monitor-status').dataset.state, 'alert');
  assert.ok(s.root.textContent.includes('Offline for 1m 1s'));
  assert.equal(beeps, 1);
  assert.ok(notices.some(([message, tone]) => tone === 'warn' && message.includes('offline')));
  phase = 1;
  await s.monitor.refresh();
  assert.ok(notices.some(([message, tone]) => tone === 'success' && message.includes('recovered')));
  assert.ok(!s.root.querySelector('.monitor-outage'));
  button(s.root, 'Monitor settings').click();
  const threshold = [...s.root.querySelectorAll('.monitor-settings-panel input[type=number]')]
    .find(input => input.closest('label').textContent.includes('Outage threshold'))!;
  threshold.value = '4';
  button(s.root, 'Save monitor settings').click();
  await flush();
  assert.equal(postedSettings?.settings.outage_threshold, 4);
  s.monitor.dispose();
});

test('resource alert validation is delegated to the monitor service and its error is surfaced', async () => {
  const requests: MonitorSettingsDocument[] = [];
  const refusal = 'Resource percentage thresholds must be between 0 and 100.';
  const s = setup({ transport: { async post(path, body) {
    if (path === '/api/monitor/settings') {
      requests.push(body);
      return { success: false, error: refusal };
    }
    return { success: true, samples: body.tabs.map((id: number) => sample(id)) };
  } } });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  button(s.root, 'Configure').click();
  const cpu = [...s.root.querySelectorAll('.monitor-config-panel input[type=number]')]
    .find(input => input.closest('label').textContent.includes('CPU threshold'))!;
  cpu.value = '101'; cpu.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  button(s.root, 'Apply server metrics').click(); await flush();
  const host = Object.values(requests[0].hosts)[0];
  assert.equal(host.resource_alerts?.cpu_percent, 101);
  assert.ok(s.errors.some(error => error.includes(refusal)));
  s.monitor.dispose();
});

test('per-server pause and metric/custom configuration are persisted and applied', async () => {
  let saved: MonitorSettingsDocument | undefined; const sampleBodies: { tabs: number[] }[] = [];
  const hosts = { success: true, max_hosts: 32,
    tabs: [{ tab: 1, name: 'server-1', host: '10.0.0.2', port: 22, protocol: 'ssh', site: null, key: 'ssh:10.0.0.2:22' },
      { tab: 2, name: 'server-2', host: '10.0.0.3', port: 22, protocol: 'ssh', site: null, key: 'ssh:10.0.0.3:22' }], sites: [] };
  const s = setup({ transport: {
    async get(path) { return path === '/api/monitor/settings' ? { success: true, document: saved ?? { version: 1, settings: { interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10, outage_threshold: 3, notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10 }, hosts: {} } } : hosts; },
    async post(path, body) {
      if (path === '/api/monitor/settings') { saved = body; return { success: true, document: body }; }
      sampleBodies.push(body);
      return { success: true, samples: body.tabs.map((id: number) => {
        const base = sample(id);
        base.snapshot!.swap = { total_bytes: 1000, used_bytes: 250, free_bytes: 750, percent: 25 };
        base.snapshot!.network = { rx_bytes_total: 1000, tx_bytes_total: 2000, rx_bytes_per_sec: 125000, tx_bytes_per_sec: 250000, rx_rate_text: '1.00 Mbps', tx_rate_text: '2.00 Mbps', interfaces: [{ name: 'eth0', rx_bytes_total: 1000, tx_bytes_total: 2000, rx_bytes_per_sec: 125000, tx_bytes_per_sec: 250000, rx_rate_text: '1.00 Mbps', tx_rate_text: '2.00 Mbps' }] };
        base.snapshot!.custom = [{ id: 'users', name: 'Users', parse: 'number', display: 'sparkline', unit: '', value: 3, text: '', display_text: '3.00', error: '' }];
        return { ...base, key: `ssh:10.0.0.${id + 1}:22` };
      }) };
    },
  } });
  await s.monitor.open();
  s.root.querySelectorAll('.monitor-picker-item input')[0].click();
  s.root.querySelectorAll('.monitor-picker-item input')[1].click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.ok(s.root.textContent.includes('25.0%'));
  assert.ok(s.root.textContent.includes('1.00 Mbps'));
  assert.ok(s.root.textContent.includes('Users'));
  s.monitor.toggleOverview();
  assert.ok(s.root.querySelector('.monitor-interface').textContent.includes('eth0'));
  s.monitor.toggleOverview();
  const firstPause = s.root.querySelector('.monitor-card [aria-label="Pause monitoring this server"]');
  firstPause.click(); await flush();
  assert.equal(saved?.hosts['ssh:10.0.0.2:22'].paused, true);
  await s.monitor.refresh();
  assert.deepEqual(sampleBodies.at(-1)?.tabs, [2]);
  const cards = [...s.root.querySelectorAll('.monitor-card')];
  [...cards[1].querySelectorAll('button')].find(node => node.textContent === 'Configure')!.click();
  button(s.root, 'Add custom metric').click();
  s.root.querySelector('[aria-label="Custom metric name"]').value = 'Load file';
  s.root.querySelector('[aria-label="Custom metric name"]').dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  s.root.querySelector('[aria-label="Custom metric command"]').value = 'cat /proc/loadavg';
  s.root.querySelector('[aria-label="Custom metric command"]').dispatchEvent(new dom.window.Event('input', { bubbles: true }));
  button(s.root, 'Apply server metrics').click(); await flush();
  assert.ok(s.errors.some(message => message.includes('Approve the custom commands')));
  const approval = [...s.root.querySelectorAll('.monitor-config-panel input[type=checkbox]')]
    .find(input => input.closest('label').textContent.includes('I approve running these custom commands'))!;
  approval.click();
  button(s.root, 'Apply server metrics').click(); await flush();
  const configured = saved!.hosts['ssh:10.0.0.3:22'] ?? saved!.hosts['tab:2'];
  assert.ok(configured.custom_metrics.some(metric => metric.name === 'Load file' && metric.command === 'cat /proc/loadavg'));
  s.monitor.dispose();
});

test('monitor configuration and one-time command cloning do not require structuredClone', async () => {
  const savedMetric: MonitorCustomMetric = { id: 'saved', name: 'Existing metric', command: 'printf 1', parse: 'number', display: 'sparkline', unit: '' };
  const savedDocument: MonitorSettingsDocument = { version: 1,
    settings: { interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10, outage_threshold: 3,
      notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10 },
    hosts: { 'tab:1': { enabled_metrics: ['cpu'], custom_metrics: [savedMetric], paused: false,
      resource_alerts: { cpu_percent: null, memory_percent: null, disk_percent: null,
        gpu_temperature_c: null, sustained_seconds: 30, cooldown_seconds: 300 } } } };
  let testedMetric: MonitorCustomMetric | undefined;
  const s = setup({ transport: {
    async get(path) {
      if (path === '/api/monitor/settings') return { success: true, document: savedDocument };
      return { success: true, max_hosts: 32, tabs: [
        { tab: 1, key: 'tab:1', name: 'server-1', host: '10.0.0.2', port: 22, protocol: 'sftp', site: null },
      ], sites: [] };
    },
    async post(path, body) {
      if (path === '/api/monitor/test-custom') {
        testedMetric = body.metric;
        return { success: true, reading: { display_text: '1', error: '' } };
      }
      return { success: true, samples: body.tabs.map((id: number) => sample(id)) };
    },
  } });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  const originalStructuredClone = globalThis.structuredClone;
  try {
    Object.assign(globalThis, { structuredClone: undefined });
    button(s.root, 'Configure').click();
    const command = s.root.querySelector('[aria-label="Custom metric command"]');
    command.value = 'printf 2'; command.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
    assert.equal(savedMetric.command, 'printf 1', 'editing the draft does not mutate the saved config');
    s.root.querySelector('.monitor-test-approval input').click();
    button(s.root, 'Test command once').click(); await flush();
    assert.equal(testedMetric?.command, 'printf 2');
    assert.equal(savedMetric.command, 'printf 1');
  } finally {
    globalThis.structuredClone = originalStructuredClone;
    s.monitor.dispose();
  }
});

test('picker clears old saved sites while reloading and after a failed refresh', async () => {
  let calls = 0; let release!: () => void;
  const s = setup({ transport: { async get(path) {
    if (path === '/api/monitor/settings') return { success: false };
    calls++;
    if (calls === 1) return { success: true, tabs: [], sites: [{name:'old',host:'old.example',port:22,protocol:'ssh'}] };
    await new Promise<void>(resolve => { release = resolve; });
    throw new Error('offline');
  } } });
  await s.monitor.open();
  assert.ok(s.root.textContent.includes('old.example'));
  const pending = s.monitor.showPicker();
  assert.ok(!s.root.textContent.includes('old.example'));
  release(); await pending;
  assert.ok(!s.root.textContent.includes('old.example'));
  assert.ok(s.errors.length);
  s.monitor.dispose();
});

test('session opt-in continues polling when closed, but pause and disposal stop it', async () => {
  let posts = 0, release!: () => void;
  const s = setup({ transport: { async post() {
    posts++;
    if (posts === 1) await new Promise<void>(resolve => { release = resolve; });
    return { success: true, samples: [sample(1)] };
  } } });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click();
  await flush(); await flush();
  assert.equal(posts, 1);
  const toggle = button(s.root, 'Continue monitoring when closed');
  assert.equal(toggle.getAttribute('aria-pressed'), 'false');
  toggle.click();
  assert.equal(toggle.getAttribute('aria-pressed'), 'true');
  s.monitor.close();
  release(); await flush(); await flush();
  await s.monitor.refresh();
  assert.equal(posts, 2);
  s.monitor.pause();
  await s.monitor.refresh(); assert.equal(posts, 2);
  s.monitor.dispose();
  await s.monitor.refresh(); assert.equal(posts, 2);
});

test('closed-monitor continuation schedules polls until disabled on reopening', async () => {
  let posts = 0;
  const s = setup({ transport: {
    async get(path) {
      if (path === '/api/monitor/settings') return { success: true, document: { version: 1, hosts: {}, settings: {
        interval_secs: 0.1, connect_timeout_secs: 10, poll_timeout_secs: 10,
        outage_threshold: 3, notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10,
      } } };
      return { success: true, max_hosts: 32, tabs: [{ tab: 1, name: 'server', host: 'host', port: 22, protocol: 'ssh', site: null }], sites: [] };
    },
    async post() { posts++; return { success: true, samples: [sample(1)] }; },
  } });
  try {
    await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
    button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
    button(s.root, 'Continue monitoring when closed').click();
    s.monitor.close(); const initial = posts;
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.ok(posts > initial, 'timer continues sampling while display is closed');
    await s.monitor.open(); await flush();
    button(s.root, 'Continue monitoring when closed').click(); s.monitor.close();
    const stopped = posts;
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(posts, stopped, 'closing without opt-in cancels the timer');
  } finally { s.monitor.dispose(); }
});

test('fleet summary and filters distinguish waiting, stale and live hosts', async () => {
  let resolveSamples!: (reply: object) => void;
  const s = setup({ transport: { async post() { return new Promise(resolve => { resolveSamples = resolve; }); } } });
  await s.monitor.open();
  s.root.querySelectorAll('.monitor-picker-item input')[0].click();
  s.root.querySelectorAll('.monitor-picker-item input')[1].click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.match(s.root.querySelector('.monitor-fleet-waiting').textContent, /2/);
  resolveSamples({ success: true, samples: [sample(1), sample(2, 'error', 'disconnected')] }); await flush(); await flush();
  assert.match(s.root.querySelector('.monitor-fleet-live').textContent, /1/);
  assert.match(s.root.querySelector('.monitor-fleet-stale').textContent, /1/);
  const filter = s.root.querySelector('[aria-label="Filter servers"]');
  filter.value = 'attention'; filter.dispatchEvent(new dom.window.Event('change'));
  assert.equal(s.root.querySelectorAll('.monitor-card').length, 1);
  assert.ok(s.root.querySelector('.monitor-card').textContent.includes('server-2'));
  const search = s.root.querySelector('[aria-label="Search servers"]');
  search.value = 'not found'; search.dispatchEvent(new dom.window.Event('input'));
  assert.equal(s.root.querySelectorAll('.monitor-card').length, 0);
  assert.ok(s.root.textContent.includes('No servers match'));
  s.monitor.dispose();
});

test('detail history is session-only and background commands are clearly disclosed', async () => {
  const s = setup(); await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  const configure = button(s.root, 'Configure'); configure.focus();
  await s.monitor.refresh();
  assert.equal(doc.activeElement?.textContent, 'Configure');
  s.monitor.toggleOverview();
  assert.equal(s.root.querySelectorAll('.monitor-history-chart').length, 3);
  const range = s.root.querySelector('.monitor-history-range select');
  range.value = '15'; range.dispatchEvent(new dom.window.Event('change'));
  assert.equal(s.root.querySelector('.monitor-history-range select').value, '15');
  const notice = s.root.querySelector('.monitor-background-notice');
  assert.equal(notice.hidden, true);
  button(s.root, 'Continue monitoring when closed').click();
  assert.equal(notice.hidden, false);
  assert.match(notice.textContent, /custom commands continue to run/);
  s.monitor.dispose();
});

test('backend monitoring failures remain visible after the request finishes', async () => {
  const s = setup({ transport: { async post() { throw new Error('offline'); } } });
  await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.match(s.root.querySelector('.monitor-status').textContent, /could not reach the backend/);
  s.monitor.dispose();
});

test('resource alerts require sustained fresh samples and observe cooldown', async () => {
  const originalNow = Date.now; let now = 100_000; Date.now = () => now;
  let cpu = 95; const notices: [message: string, tone: string][] = [];
  const document: MonitorSettingsDocument = { version: 1, settings: { interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10,
    outage_threshold: 3, notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10 },
    hosts: { 'ssh:10.0.0.2:22': { enabled_metrics: ['cpu'], custom_metrics: [], paused: false,
      resource_alerts: { cpu_percent: 90, memory_percent: null, disk_percent: null, gpu_temperature_c: null, sustained_seconds: 1, cooldown_seconds: 10 } } } };
  const s = setup({ transport: {
    async get(path) { return path === '/api/monitor/settings' ? { success: true, document } : { success: true, tabs: [{ tab: 1, name: 'one', host: '10.0.0.2', port: 22, protocol: 'ssh', site: null, key: 'ssh:10.0.0.2:22' }], sites: [] }; },
    async post() { const item = sample(1); item.key = 'ssh:10.0.0.2:22'; item.snapshot!.cpu.percent = cpu; return { success: true, samples: [item] }; },
  }, options: { onNotice: (message, tone) => notices.push([message, tone]) } });
  try {
    await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
    button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
    assert.equal(notices.length, 0);
    now += 1100; await s.monitor.refresh();
    assert.equal(notices.filter(item => item[1] === 'warn').length, 1);
    assert.ok(s.root.querySelector('.monitor-resource-alert'));
    await s.monitor.refresh(); assert.equal(notices.filter(item => item[1] === 'warn').length, 1);
    cpu = 20; now += 1000; await s.monitor.refresh();
    assert.equal(notices.filter(item => item[1] === 'success').length, 1);
    cpu = 95; now += 1000; await s.monitor.refresh(); now += 1100; await s.monitor.refresh();
    assert.equal(notices.filter(item => item[1] === 'warn').length, 1);
    now += 8000; await s.monitor.refresh();
    assert.equal(notices.filter(item => item[1] === 'warn').length, 2);
  } finally { s.monitor.dispose(); Date.now = originalNow; }
});

test('testing a draft command requires separate one-time approval and does not save it', async () => {
  const requests: [path: string, body: any][] = [];
  const s = setup({ transport: { async post(path, body) {
    requests.push([path, structuredClone(body)]);
    if (path === '/api/monitor/test-custom') return { success: true, reading: { display_text: '42', error: '' } };
    return { success: true, samples: body.tabs.map((id: number) => sample(id)) };
  } } });
  await s.monitor.open(); s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  button(s.root, 'Configure').click(); button(s.root, 'Add custom metric').click();
  const name = s.root.querySelector('[aria-label="Custom metric name"]'); name.value = 'test'; name.dispatchEvent(new dom.window.Event('input'));
  const command = s.root.querySelector('[aria-label="Custom metric command"]'); command.value = 'echo 42'; command.dispatchEvent(new dom.window.Event('input'));
  button(s.root, 'Test command once').click(); await flush();
  assert.ok(!requests.some(([path]) => path === '/api/monitor/test-custom'));
  const approve = s.root.querySelector('.monitor-test-approval input'); approve.click();
  command.value = 'echo 43'; command.dispatchEvent(new dom.window.Event('input'));
  assert.equal(approve.checked, false);
  approve.click(); button(s.root, 'Test command once').click(); await flush();
  const repeated = s.root.querySelector('.monitor-repeat-approval input');
  repeated.click(); assert.equal(repeated.checked, true);
  command.value = 'echo 44'; command.dispatchEvent(new dom.window.Event('input'));
  assert.equal(repeated.checked, false);
  assert.equal(requests.find(([path]) => path === '/api/monitor/test-custom')![1].metric.command, 'echo 43');
  assert.equal(s.root.querySelector('.monitor-test-result').textContent, '42');
  assert.ok(!requests.some(([path]) => path === '/api/monitor/settings'));
  s.monitor.dispose();
});

test('failed settings load cannot overwrite saved settings with defaults', async () => {
  const posts: unknown[] = [];
  const s = setup({ transport: {
    async get(path) {
      if (path === '/api/monitor/settings') throw new Error('settings unavailable');
      return { success: true, tabs: [], sites: [] };
    },
    async post(path, body) { posts.push([path, body]); return { success: true, document: body }; },
  } });
  await s.monitor.open();
  button(s.root, 'Monitor settings').click();
  button(s.root, 'Save monitor settings').click();
  await flush();
  assert.equal(posts.length, 0);
  assert.ok(s.errors.some(error => error.includes('settings unavailable')));
  s.monitor.dispose();
});

test('picker shows each connected or saved endpoint only once and keeps the selected tab', async () => {
  const hosts = { success: true, max_hosts: 32,
    tabs: [{tab: 7, name:'other tab', host:'EXAMPLE.COM', port:22, protocol:'sftp', site:'main'},
      {tab: 8, name:'selected tab', host:'example.com', port:22, protocol:'ssh', site:'main'}],
    sites: [{name:'main', host:'example.com', port:22, protocol:'ssh'},
      {name:'alias', host:'EXAMPLE.COM', port:22, protocol:'sftp'},
      {name:'other port', host:'example.com', port:2222, protocol:'ssh'}] };
  const s = setup({transport: { async get(path) {
    if (path === '/api/monitor/settings') return {success:true, document: {version:1, hosts:{}, settings:{interval_secs:5, connect_timeout_secs:10, poll_timeout_secs:10, outage_threshold:3, notify_on_outage:true, beep_on_outage:false, beep_cooldown_secs:10}}};
    return hosts;
  } }});
  await s.monitor.open();
  assert.equal(s.root.querySelectorAll('.monitor-picker-item').length, 2);
  assert.ok(s.root.textContent.includes('other port'));
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.deepEqual(s.monitor.selectedHosts, [7]);
  // The selected tab remains the representative even if another tab sorts first.
  hosts.tabs.reverse();
  await s.monitor.showPicker();
  assert.equal(s.root.querySelectorAll('.monitor-picker-item').length, 2);
  assert.equal(s.root.querySelector('.monitor-picker-item input').checked, true);
  assert.ok(s.root.querySelector('.monitor-picker-item').textContent.includes('other tab'));
  assert.equal(s.connected(), 0);
  s.monitor.dispose();
});

test('a saved site connected while the picker is open reuses that connection', async () => {
  let tabs: MonitorTabCandidate[] = [];
  let connections = 0;
  const site: MonitorSiteCandidate = {name:'saved', host:'server.example', port:22, protocol:'ssh'};
  const s = setup({ transport: { async get(path) {
    if (path === '/api/monitor/settings') return {success:true, document: {version:1, hosts:{}, settings:{interval_secs:5, connect_timeout_secs:10, poll_timeout_secs:10, outage_threshold:3, notify_on_outage:true, beep_on_outage:false, beep_cooldown_secs:10}}};
    return {success:true, max_hosts:32, tabs, sites:[site]};
  } }, options: { connectSite: async () => { connections++; return 9; } } });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  tabs = [{tab:9, name:'existing', host:'SERVER.EXAMPLE', port:22, protocol:'ssh', site:'saved'}];
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.equal(connections, 0);
  assert.deepEqual(s.monitor.selectedHosts, [9]);
  await s.monitor.showPicker();
  assert.equal(s.root.querySelectorAll('.monitor-picker-item').length, 1);
  assert.equal(s.root.querySelector('.monitor-picker-item input').checked, true);
  s.monitor.dispose();
});

test('monitoring a saved site does not add a second picker entry after connecting', async () => {
  const site: MonitorSiteCandidate = {name:'production', host:'host.example', port:22, protocol:'sftp'};
  let tabs: MonitorTabCandidate[] = [];
  const s = setup({ transport: { async get(path) {
    if (path === '/api/monitor/settings') return {success:true, document: {version:1, hosts:{}, settings:{interval_secs:5, connect_timeout_secs:10, poll_timeout_secs:10, outage_threshold:3, notify_on_outage:true, beep_on_outage:false, beep_cooldown_secs:10}}};
    return {success:true, max_hosts:32, tabs, sites:[site]};
  } }, options: {connectSite: async () => {
    tabs = [{tab:5, name:'production', host:site.host, port:site.port, protocol:site.protocol, site:site.name}];
    return 5;
  }} });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush(); await flush();
  assert.deepEqual(s.monitor.selectedHosts, [5]);
  await s.monitor.showPicker();
  assert.equal(s.root.querySelectorAll('.monitor-picker-item').length, 1);
  assert.equal(s.root.querySelector('.monitor-picker-item input').checked, true);
  s.monitor.dispose();
});

test('a failed connection recheck keeps the picker open and opens no new connection', async () => {
  let requests = 0;
  const errors: string[] = [];
  const s = setup({transport: { async get(path) {
    if (path === '/api/monitor/settings') return {success:true, document: {version:1, hosts:{}, settings:{interval_secs:5, connect_timeout_secs:10, poll_timeout_secs:10, outage_threshold:3, notify_on_outage:true, beep_on_outage:false, beep_cooldown_secs:10}}};
    if (++requests > 1) throw new Error('cannot refresh');
    return {success:true, max_hosts:32, tabs:[], sites:[{name:'site', host:'example', port:22, protocol:'ssh'}]};
  }}, options: {onError: error => errors.push(error)} });
  await s.monitor.open();
  s.root.querySelector('.monitor-picker-item input').click();
  button(s.root, 'Monitor selected servers').click(); await flush();
  assert.equal(s.connected(), 0);
  assert.equal(s.root.querySelector('.monitor-picker-item input').checked, true);
  assert.ok(errors.some(error => error.includes('cannot refresh')));
  s.monitor.dispose();
});

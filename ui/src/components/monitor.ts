import type { TransportClient } from '../transport/client.js';
import type {
  MonitorBuiltinMetric, MonitorCustomMetric, MonitorCustomReading, MonitorGpu, MonitorHostConfig, MonitorHostsResponse,
  MonitorSample, MonitorSampleResponse, MonitorResourceAlerts, MonitorSettingsDocument, MonitorSettingsResponse,
  MonitorSiteCandidate, MonitorSnapshot, MonitorTabCandidate,
} from '../types/api.js';

export type MonitorTranslate = (key: string, values?: Record<string, string | number>) => string;
export interface ServerMonitorOptions {
  root: HTMLElement;
  transport: Pick<TransportClient, 'get' | 'post'>;
  translate?: MonitorTranslate;
  /** Uses the application's existing connection and host-key approval flow. */
  connectSite: (site: MonitorSiteCandidate, timeoutSeconds: number) => Promise<number | null>;
  openTerminal: (tab: number) => void | Promise<void>;
  onClose: () => void;
  onError?: (message: string) => void;
  /** Outage/recovery notices. The backend logs them even when this is silent. */
  onNotice?: (message: string, tone: 'warn' | 'success') => void;
  /** Host-provided audible alert; the backend registry evaluates the cooldown. */
  playAlert?: () => void;
}

// Only the literal endpoint can be compared reliably; DNS aliases, tunnels and
// different ports may identify different machines and must not be guessed at.
function endpointKey(candidate: { host: string; port: number }): string {
  return JSON.stringify([candidate.host.trim().toLowerCase(), candidate.port]);
}

const BUILTIN_METRICS: MonitorBuiltinMetric[] = ['cpu', 'mem', 'swap', 'disk', 'load', 'net', 'gpu'];
const METRIC_LABELS: Record<MonitorBuiltinMetric, string> = {
  cpu: 'CPU', mem: 'RAM', swap: 'Swap', disk: 'Disk', load: 'Load 1m', net: 'Network', gpu: 'GPU',
};

function defaultResourceAlerts(): MonitorResourceAlerts {
  return { cpu_percent: null, memory_percent: null, disk_percent: null, gpu_temperature_c: null, sustained_seconds: 30, cooldown_seconds: 300 };
}

function defaultHostConfig(): MonitorHostConfig {
  return { enabled_metrics: [...BUILTIN_METRICS], custom_metrics: [], paused: false };
}

function defaultDocument(): MonitorSettingsDocument {
  return {
    version: 1,
    settings: {
      interval_secs: 5, connect_timeout_secs: 10, poll_timeout_secs: 10,
      outage_threshold: 3, notify_on_outage: true, beep_on_outage: false, beep_cooldown_secs: 10,
    },
    hosts: {},
  };
}

/**
 * Shared multi-server display. The page owns the modal element and connection
 * callbacks; this component owns selection, rendering and a single-flight poll,
 * while rolling history, stale snapshots, sparklines, scales and alert cooldowns
 * are computed in `sshboss-service`.
 * Closing stops polling unless the user opts in for this page session; pausing
 * always stops polling. Neither disconnects a file-transfer session.
 * Remote strings are always textContent, never HTML.
 */
export class ServerMonitor {
  private readonly options: ServerMonitorOptions;
  private readonly root: HTMLElement;
  private readonly doc: Document;
  private readonly t: MonitorTranslate;
  private readonly selected = new Set<number>();
  private readonly samples = new Map<number, MonitorSample>();
  private readonly keys = new Map<number, string>();
  private readonly alertStates = new Map<number, Map<string, { since: number | null; last: number; lastNotice: number | null; active: boolean }>>();
  private readonly history = new Map<number, { time: number; cpu: number | null; mem: number | null; disk: number | null }[]>();
  private historyMinutes = 5;
  private sites: MonitorSiteCandidate[] = [];
  private tabs: MonitorTabCandidate[] = [];
  private maxHosts = 32;
  private interval = 5;
  private timeout = 10;
  private connectTimeout = 10;
  private compact = false;
  private overview = true;
  private current = 0;
  private opened = false;
  private continueWhenClosed = false;
  private paused = false;
  private picking = false;
  private connecting = false;
  private inFlight = false;
  private pollRequested = false;
  private generation = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private document: MonitorSettingsDocument = defaultDocument();
  private settingsLoaded = false;
  private settingsOpen = false;
  private backendError = '';
  private search = '';
  private filter = 'all';
  private sort = 'name';
  private overviewTools!: HTMLElement;
  private configKey: string | null = null;
  private configDraft: MonitorHostConfig | null = null;
  private configApproved = false;
  private customCounter = 0;
  private statusElement!: HTMLElement;
  private content!: HTMLElement;
  private settingsPanel!: HTMLElement;
  private pauseButton!: HTMLButtonElement;
  private viewButton!: HTMLButtonElement;
  private compactButton!: HTMLButtonElement;
  private previousButton!: HTMLButtonElement;
  private nextButton!: HTMLButtonElement;
  private shellButton!: HTMLButtonElement;
  private settingsButton!: HTMLButtonElement;
  private backgroundButton!: HTMLButtonElement;
  private backgroundNotice!: HTMLElement;

  public constructor(options: ServerMonitorOptions) {
    this.options = options;
    this.root = options.root;
    this.doc = options.root.ownerDocument;
    this.t = options.translate ?? ((key, values) => key.replace(/\{([a-z]+)\}/g,
      (match, name: string) => values?.[name] === undefined ? match : String(values[name])));
    this.build();
  }

  public get isOpen(): boolean { return this.opened; }
  public get selectedHosts(): number[] { return [...this.selected]; }
  public get currentHost(): number | null { return this.selected.has(this.current) ? this.current : null; }
  public get isPaused(): boolean { return this.paused; }

  public async open(): Promise<void> {
    this.opened = true;
    this.generation++;
    this.root.classList.add('monitor-open');
    if (!this.selected.size) this.picking = true;
    this.tabs = []; this.sites = [];
    this.render();
    this.root.focus();
    await Promise.all([this.loadHosts(), this.loadSettings()]);
    if (this.opened && !this.paused && !this.picking) this.requestPoll();
  }

  public close(): void {
    if (!this.opened) return;
    this.opened = false;
    if (!this.continueWhenClosed) {
      this.pollRequested = false;
      this.resetResourceAlerts();
      this.generation++;
      this.stopTimer();
    }
    this.root.classList.remove('monitor-open');
    this.options.onClose();
  }

  public pause(): void {
    this.paused = true;
    this.resetResourceAlerts();
    this.pollRequested = false;
    this.generation++;
    this.stopTimer();
    this.renderStatus();
    if (this.opened && !this.picking) this.renderContent();
  }

  public resume(): void {
    if (!this.opened) return;
    this.paused = false;
    this.generation++;
    this.renderStatus();
    if (!this.picking) { this.renderContent(); this.requestPoll(); }
  }

  public toggleOverview(): void {
    this.overview = !this.overview;
    if (!this.overview && !this.selected.has(this.current)) this.current = this.selectedHosts[0] ?? 0;
    this.render();
  }

  public toggleCompact(): void { this.compact = !this.compact; this.render(); }

  public nextHost(direction = 1): void {
    const ids = this.selectedHosts;
    if (!ids.length) return;
    const index = ids.indexOf(this.current);
    this.current = ids[(Math.max(0, index) + direction + ids.length) % ids.length]!;
    this.overview = false;
    this.render();
  }

  public async showPicker(): Promise<void> {
    this.picking = true;
    this.generation++;
    this.stopTimer();
    this.tabs = []; this.sites = [];
    this.render();
    await this.loadHosts();
  }

  public async refresh(): Promise<void> {
    if (!this.pollingAllowed() || this.picking || this.paused || this.inFlight) return;
    this.pollRequested = false;
    this.inFlight = true;
    const generation = this.generation;
    const ids = this.activeHosts();
    this.renderStatus();
    try {
      if (!ids.length) return;
      const reply = await this.options.transport.post<MonitorSampleResponse>('/api/monitor/sample',
        { tabs: ids, timeout: this.timeout });
      if (!this.pollingAllowed() || generation !== this.generation || this.paused || this.picking) return;
      if (!reply.success || !Array.isArray(reply.samples)) throw new Error(this.t('The monitoring request failed.'));
      this.backendError = '';
      for (const sample of reply.samples) {
        if (!this.selected.has(sample.tab)) continue;
        if (sample.key) this.keys.set(sample.tab, sample.key);
        this.samples.set(sample.tab, sample);
        this.recordHistory(sample);
        this.evaluateResourceAlerts(sample);
        this.notifyOutage(sample);
      }
      // Do not replace an editor containing an in-flight one-time test or
      // unsaved approval while polling continues in the background.
      if (!this.configDraft) this.renderContent(); else this.renderStatus();
    } catch (error) {
      if (this.pollingAllowed() && generation === this.generation) {
        this.options.onError?.(String((error as Error)?.message ?? error));
        this.backendError = this.t('Monitoring could not reach the backend.');
        this.resetResourceAlerts();
        for (const id of ids) {
          const series = this.history.get(id);
          if (series) {
            const now = Date.now();
            series.push({ time: now, cpu: null, mem: null, disk: null });
            while (series.length > 900 || (series.length && series[0]!.time < now - 15 * 60_000)) series.shift();
          }
        }
        if (!this.configDraft) this.renderContent();
      }
    } finally {
      this.inFlight = false;
      if (this.pollingAllowed() && !this.paused && !this.picking && this.activeHosts().length) {
        this.stopTimer();
        const immediate = this.pollRequested || generation !== this.generation;
        this.pollRequested = false;
        this.timer = setTimeout(() => this.requestPoll(), immediate ? 0 : this.interval * 1000);
      }
      if (this.opened) this.renderStatus();
    }
  }

  /** Scoped shortcuts. Return true only when this display consumed the key. */
  public handleKey(event: KeyboardEvent): boolean {
    if (!this.opened || event.ctrlKey || event.metaKey || event.altKey) return false;
    const target = event.target as HTMLElement | null;
    if (target?.closest('input, textarea, select, [contenteditable="true"]')) return false;
    const key = event.key.toLowerCase();
    if (!['t', 'n', 'm', 'c', 's', 'q'].includes(key)) return false;
    event.preventDefault();
    if (key === 't') this.toggleOverview();
    if (key === 'n') this.nextHost();
    if (key === 'm') this.toggleCompact();
    if (key === 'c') void this.showPicker();
    if (key === 's') void this.openShell();
    if (key === 'q') this.close();
    return true;
  }

  public dispose(): void {
    this.continueWhenClosed = false;
    this.close();
    this.generation++;
    this.stopTimer();
    this.root.replaceChildren();
    this.history.clear();
    this.alertStates.clear();
  }

  private pollingAllowed(): boolean { return this.opened || this.continueWhenClosed; }
  private requestPoll(): void { this.pollRequested = true; void this.refresh(); }
  private stopTimer(): void { if (this.timer !== null) clearTimeout(this.timer); this.timer = null; }
  private activeHosts(): number[] { return this.selectedHosts.filter(id => !this.isHostPaused(id)); }

  private hostKey(id: number): string {
    return this.samples.get(id)?.key || this.keys.get(id)
      || this.tabs.find(tab => tab.tab === id)?.key || `tab:${id}`;
  }

  private hostConfig(key: string): MonitorHostConfig {
    return this.document.hosts[key] ?? defaultHostConfig();
  }

  private isHostPaused(id: number): boolean { return this.hostConfig(this.hostKey(id)).paused; }
  private enabled(id: number, metric: MonitorBuiltinMetric): boolean {
    return this.hostConfig(this.hostKey(id)).enabled_metrics.includes(metric);
  }

  private element<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', text?: string): HTMLElementTagNameMap[K] {
    const node = this.doc.createElement(tag);
    node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  private button(text: string, action: () => void, className = 'btn'): HTMLButtonElement {
    const button = this.element('button', className, this.t(text));
    button.type = 'button';
    button.addEventListener('click', action);
    return button;
  }
  private build(): void {
    this.root.tabIndex = -1;
    this.root.replaceChildren();
    const controls = this.element('div', 'monitor-controls');
    const choose = this.button('Choose servers', () => void this.showPicker(), 'btn btn-primary');
    controls.append(choose);
    this.viewButton = this.button('Overview', () => this.toggleOverview());
    this.viewButton.title = this.t('Toggle overview and single-server detail (t)');
    this.previousButton = this.button('Previous server', () => this.nextHost(-1));
    this.nextButton = this.button('Next server', () => this.nextHost());
    this.nextButton.title = this.t('Next server (n)');
    this.compactButton = this.button('Compact GPUs', () => this.toggleCompact());
    this.compactButton.title = this.t('Toggle compact GPU cards (m)');
    this.shellButton = this.button('SSH shell', () => void this.openShell());
    this.shellButton.title = this.t('Open a shell on the current server; return here when it closes (s)');
    this.pauseButton = this.button('Pause', () => this.paused ? this.resume() : this.pause());
    this.backgroundButton = this.button('Continue monitoring when closed', () => {
      this.continueWhenClosed = !this.continueWhenClosed;
      this.backgroundButton.setAttribute('aria-pressed', String(this.continueWhenClosed));
      this.backgroundNotice.hidden = !this.continueWhenClosed;
    });
    this.backgroundButton.setAttribute('aria-pressed', 'false');
    this.backgroundButton.title = this.t('For this app session only. Approved custom commands keep running while the monitor is closed.');
    this.settingsButton = this.button('Monitor settings', () => { this.settingsOpen = !this.settingsOpen; this.renderSettingsPanel(); });
    controls.append(this.viewButton, this.previousButton, this.nextButton, this.compactButton,
      this.shellButton, this.pauseButton, this.backgroundButton, this.settingsButton, this.button('Refresh now', () => this.requestPoll()));
    this.settingsPanel = this.element('div', 'monitor-settings-panel');
    this.settingsPanel.hidden = true;
    this.statusElement = this.element('div', 'monitor-status');
    this.statusElement.setAttribute('role', 'status');
    this.statusElement.setAttribute('aria-live', 'polite');
    this.backgroundNotice = this.element('p', 'monitor-background-notice', this.t('Monitoring continues while this app is running. Approved custom commands continue to run on their servers every poll. Pause monitoring to stop them.'));
    this.backgroundNotice.hidden = true;
    this.content = this.element('div', 'monitor-content');
    this.overviewTools = this.element('div', 'monitor-overview-tools');
    const search = this.element('input', 'input-field');
    search.type = 'search'; search.placeholder = this.t('Search servers');
    search.setAttribute('aria-label', this.t('Search servers'));
    search.addEventListener('input', () => { this.search = search.value; this.renderContent(); });
    const select = (label: string, items: [string, string][], change: (value: string) => void): HTMLSelectElement => {
      const node = this.element('select', 'input-field'); node.setAttribute('aria-label', this.t(label));
      for (const [value, text] of items) { const option = this.element('option', '', this.t(text)); option.value = value; node.append(option); }
      node.addEventListener('change', () => { change(node.value); this.renderContent(); });
      return node;
    };
    this.overviewTools.append(search,
      select('Filter servers', [['all', 'All servers'], ['attention', 'Needs attention'], ['live', 'Live'], ['paused', 'Paused'], ['waiting', 'Waiting for sample']], value => { this.filter = value; }),
      select('Sort servers', [['name', 'Name'], ['status', 'Status'], ['cpu', 'CPU'], ['mem', 'RAM'], ['disk', 'Disk']], value => { this.sort = value; }));
    this.root.append(controls, this.settingsPanel, this.statusElement, this.backgroundNotice, this.overviewTools, this.content);
  }

  private numericInput(label: string, value: number, min: number, max: number, step: number): { wrapper: HTMLElement; input: HTMLInputElement } {
    const wrapper = this.element('label', 'monitor-number');
    const input = this.element('input', 'input-field');
    input.type = 'number'; input.min = String(min); input.max = String(max); input.step = String(step); input.value = String(value);
    wrapper.append(this.element('span', '', this.t(label)), input);
    return { wrapper, input };
  }

  private checkbox(label: string, checked: boolean): { wrapper: HTMLElement; input: HTMLInputElement } {
    const wrapper = this.element('label', 'monitor-check');
    const input = this.element('input'); input.type = 'checkbox'; input.checked = checked;
    wrapper.append(input, this.element('span', '', this.t(label)));
    return { wrapper, input };
  }

  private async loadSettings(): Promise<void> {
    this.settingsLoaded = false;
    try {
      const reply = await this.options.transport.get<MonitorSettingsResponse>('/api/monitor/settings');
      if (!reply?.success || !reply.document) throw new Error(this.t('The monitoring request failed.'));
      this.document = { ...defaultDocument(), ...reply.document,
        settings: { ...defaultDocument().settings, ...reply.document.settings },
        hosts: reply.document.hosts ?? {} };
      this.settingsLoaded = true;
      this.interval = this.document.settings.interval_secs;
      this.timeout = this.document.settings.poll_timeout_secs;
      this.connectTimeout = this.document.settings.connect_timeout_secs;
      if (this.settingsOpen) this.renderSettingsPanel();
      if (this.opened && !this.picking) this.renderContent();
      if (this.opened) this.renderStatus();
    } catch (error) {
      this.options.onError?.(String((error as Error)?.message ?? error));
    }
  }

  private async saveDocument(next: MonitorSettingsDocument): Promise<boolean> {
    try {
      if (!this.settingsLoaded) throw new Error(this.t('The monitoring request failed.'));
      const reply = await this.options.transport.post<MonitorSettingsResponse>('/api/monitor/settings', next);
      if (!reply?.success || !reply.document) throw new Error(this.t('The monitoring request failed.'));
      this.document = reply.document;
      this.interval = this.document.settings.interval_secs;
      this.timeout = this.document.settings.poll_timeout_secs;
      this.connectTimeout = this.document.settings.connect_timeout_secs;
      return true;
    } catch (error) {
      this.options.onError?.(String((error as Error)?.message ?? error));
      return false;
    }
  }

  private renderSettingsPanel(): void {
    this.settingsPanel.hidden = !this.settingsOpen;
    this.settingsButton.setAttribute('aria-pressed', String(this.settingsOpen));
    this.settingsPanel.replaceChildren();
    if (!this.settingsOpen) return;
    const settings = this.document.settings;
    const interval = this.numericInput('Refresh every', settings.interval_secs, 0.1, 60, 0.1);
    const poll = this.numericInput('Sample timeout', settings.poll_timeout_secs, 0.1, 30, 0.1);
    const connect = this.numericInput('Connection timeout', settings.connect_timeout_secs, 1, 60, 1);
    const threshold = this.numericInput('Outage threshold', settings.outage_threshold, 1, 100, 1);
    const cooldown = this.numericInput('Beep cooldown', settings.beep_cooldown_secs, 0, 600, 1);
    const notify = this.checkbox('Notify on outage and recovery', settings.notify_on_outage);
    const beep = this.checkbox('Beep on outage', settings.beep_on_outage);
    const grid = this.element('div', 'monitor-settings-grid');
    grid.append(interval.wrapper, poll.wrapper, connect.wrapper, threshold.wrapper, cooldown.wrapper);
    const actions = this.element('div', 'monitor-picker-actions');
    const save = this.button('Save monitor settings', () => {
      const read = (input: HTMLInputElement, fallback: number): number => Number.isFinite(input.valueAsNumber) ? input.valueAsNumber : fallback;
      void this.saveDocument({ ...this.document, settings: {
        interval_secs: read(interval.input, settings.interval_secs),
        poll_timeout_secs: read(poll.input, settings.poll_timeout_secs),
        connect_timeout_secs: read(connect.input, settings.connect_timeout_secs),
        outage_threshold: Math.round(read(threshold.input, settings.outage_threshold)),
        notify_on_outage: notify.input.checked,
        beep_on_outage: beep.input.checked,
        beep_cooldown_secs: Math.round(read(cooldown.input, settings.beep_cooldown_secs)),
      } }).then(ok => {
        if (!ok) return;
        this.settingsOpen = false; this.renderSettingsPanel(); this.renderStatus();
        this.stopTimer(); if (!this.paused && !this.picking) this.requestPoll();
      });
    }, 'btn btn-primary');
    const test = this.button('Test beep', () => this.options.playAlert?.());
    actions.append(test, save);
    this.settingsPanel.append(this.element('h3', '', this.t('Monitor settings')), grid,
      notify.wrapper, beep.wrapper,
      this.element('p', 'hint', this.t('Seconds; outage threshold is consecutive failed polls. Settings are saved on this device.')), actions);
  }

  private async loadHosts(): Promise<void> {
    const generation = this.generation;
    try {
      const reply = await this.options.transport.get<MonitorHostsResponse>('/api/monitor/hosts');
      if (!this.opened || generation !== this.generation) return;
      if (!reply.success) throw new Error(this.t('Cannot list servers.'));
      const tabs = Array.isArray(reply.tabs) ? reply.tabs : [];
      const sites = Array.isArray(reply.sites) ? reply.sites : [];
      // Prefer an already-selected connection, preserving its history and
      // settings if another tab to the same endpoint was opened meanwhile.
      const ordered = [...tabs].sort((a, b) => Number(this.selected.has(b.tab)) - Number(this.selected.has(a.tab)));
      const endpoints = new Set<string>();
      this.tabs = ordered.filter(tab => {
        const key = endpointKey(tab);
        if (endpoints.has(key)) return false;
        endpoints.add(key); return true;
      });
      this.sites = sites.filter(site => {
        const key = endpointKey(site);
        if (endpoints.has(key)) return false;
        endpoints.add(key); return true;
      });
      this.maxHosts = Math.max(1, Math.min(32, reply.max_hosts || 32));
      const live = new Set(this.tabs.map(tab => tab.tab));
      for (const id of this.selected) if (!live.has(id)) { this.selected.delete(id); this.samples.delete(id); this.keys.delete(id); this.history.delete(id); this.alertStates.delete(id); }
      if (this.picking) this.renderPicker(); else this.renderContent();
      this.renderStatus();
    } catch (error) {
      if (this.opened && generation === this.generation) this.options.onError?.(String((error as Error)?.message ?? error));
    }
  }

  private render(): void { this.renderStatus(); if (this.picking) this.renderPicker(); else this.renderContent(); }

  private renderStatus(): void {
    this.pauseButton.textContent = this.t(this.paused ? 'Resume monitoring' : 'Pause');
    this.viewButton.textContent = this.t(this.overview ? 'Overview' : 'Server detail');
    this.viewButton.setAttribute('aria-pressed', String(this.overview));
    this.compactButton.setAttribute('aria-pressed', String(this.compact));
    this.previousButton.disabled = this.selected.size < 2;
    this.nextButton.disabled = this.selected.size < 2;
    this.shellButton.disabled = !this.selected.size || this.picking;
    this.overviewTools.hidden = this.picking || !this.overview || !this.selected.size;
    const samples = [...this.samples.values()].filter(sample => this.selected.has(sample.tab));
    const failed = samples.filter(sample => sample.status !== 'ok').length;
    const outages = samples.filter(sample => sample.outage && !this.paused && !this.isHostPaused(sample.tab)).length;
    const resourceAlerts = this.selectedHosts.filter(id => this.hostState(id) === 'alert').length;
    this.statusElement.dataset.state = this.picking ? 'picking' : this.backendError ? 'warning' : this.paused || (!this.activeHosts().length && this.selected.size > 0) ? 'paused' : outages || resourceAlerts ? 'alert' : failed ? 'warning' : 'active';
    this.statusElement.textContent = this.picking ? this.t('Choose up to {count} Linux servers.', { count: this.maxHosts })
      : this.backendError ? this.backendError
      : this.paused ? this.t('Monitoring paused. SSH sessions stay connected.')
      : !this.activeHosts().length && this.selected.size ? this.t('All selected servers are paused.')
      : this.inFlight ? this.t('Sampling selected servers…')
      : this.t('{count} servers selected · {failed} need attention · {outages} offline', { count: this.selected.size, failed, outages });
  }

  private renderPicker(): void {
    this.content.replaceChildren();
    const intro = this.element('p', 'hint', this.t('Select open sessions or saved SSH sites. New connections use the normal host-key verification. Removing a server here does not close its session.'));
    const list = this.element('div', 'monitor-picker-list');
    const pendingSites = new Set<string>();
    const pendingTabs = new Set(this.selected);
    const count = () => pendingTabs.size + pendingSites.size;
    const updateCount = () => { apply.disabled = !count() || count() > this.maxHosts || this.connecting; };
    for (const tab of this.tabs) {
      const label = this.element('label', 'monitor-picker-item');
      const check = this.element('input'); check.type = 'checkbox'; check.checked = this.selected.has(tab.tab);
      check.addEventListener('change', () => { if (check.checked) pendingTabs.add(tab.tab); else pendingTabs.delete(tab.tab); updateCount(); });
      const copy = this.element('span', 'monitor-picker-copy');
      copy.append(this.element('strong', '', tab.name), this.element('small', 'hint', `${tab.host}:${tab.port} · ${tab.protocol.toUpperCase()}`));
      label.append(check, copy, this.element('span', 'monitor-badge', this.t('Connected')));
      list.append(label);
    }
    for (const site of this.sites) {
      const label = this.element('label', 'monitor-picker-item');
      const check = this.element('input'); check.type = 'checkbox';
      check.addEventListener('change', () => { if (check.checked) pendingSites.add(site.name); else pendingSites.delete(site.name); updateCount(); });
      const copy = this.element('span', 'monitor-picker-copy');
      copy.append(this.element('strong', '', site.name), this.element('small', 'hint', `${site.host}:${site.port} · ${site.protocol.toUpperCase()}`));
      label.append(check, copy, this.element('span', 'hint', this.t('Saved site')));
      list.append(label);
    }
    if (!this.tabs.length && !this.sites.length) list.append(this.element('p', 'monitor-empty', this.t('No SSH servers yet. Add a site in the session manager, or import your OpenSSH configuration there first.')));
    const actions = this.element('div', 'monitor-picker-actions');
    const apply = this.button('Monitor selected servers', () => void applySelection(), 'btn btn-primary');
    const cancel = this.button('Cancel', () => { this.picking = false; this.render(); if (!this.paused) this.requestPoll(); });
    cancel.disabled = !this.selected.size;
    actions.append(cancel, apply);
    const applySelection = async (): Promise<void> => {
      if (this.connecting || !count() || count() > this.maxHosts) return;
      this.connecting = true; apply.disabled = true;
      this.statusElement.textContent = this.t('Connecting selected servers…');
      const generation = this.generation;
      // Another part of the app may have connected a site since the picker
      // opened. Reuse that tab rather than opening another SSH connection.
      let freshTabs: MonitorTabCandidate[] = [];
      if (pendingSites.size) {
        try {
          const fresh = await this.options.transport.get<MonitorHostsResponse>('/api/monitor/hosts');
          if (!fresh.success || !Array.isArray(fresh.tabs)) throw new Error(this.t('Cannot list servers.'));
          freshTabs = fresh.tabs;
        } catch (error) {
          this.connecting = false;
          if (this.opened && generation === this.generation) {
            this.options.onError?.(String((error as Error)?.message ?? error));
            this.renderStatus(); updateCount();
          }
          return;
        }
      }
      // Sequential saved-site login lets the existing host-key dialog finish
      // before another connection can ask a different security question.
      for (const name of pendingSites) {
        if (!this.opened || generation !== this.generation) break;
        const site = this.sites.find(candidate => candidate.name === name);
        if (!site) continue;
        const existing = freshTabs.find(tab => endpointKey(tab) === endpointKey(site));
        if (existing) { pendingTabs.add(existing.tab); continue; }
        try {
          const id = await this.options.connectSite(site, this.connectTimeout);
          if (id !== null && this.opened && generation === this.generation) pendingTabs.add(id);
        } catch (error) { this.options.onError?.(String((error as Error)?.message ?? error)); }
      }
      this.connecting = false;
      if (!this.opened || generation !== this.generation) return;
      if (pendingTabs.size > this.maxHosts) {
        this.options.onError?.(this.t('Choose up to {count} Linux servers.', { count: this.maxHosts }));
        updateCount(); return;
      }
      this.selected.clear(); pendingTabs.forEach(id => this.selected.add(id));
      for (const id of this.samples.keys()) if (!this.selected.has(id)) { this.samples.delete(id); this.history.delete(id); this.alertStates.delete(id); }
      this.current = this.selectedHosts[0] ?? 0;
      this.picking = false;
      await this.loadHosts();
      this.render();
      if (!this.paused) this.requestPoll();
    };
    updateCount();
    this.content.append(intro, list, actions);
  }

  private hostState(id: number): 'live' | 'paused' | 'waiting' | 'stale' | 'offline' | 'alert' {
    if (this.paused || this.isHostPaused(id)) return 'paused';
    const sample = this.samples.get(id);
    if (!sample) return 'waiting';
    if (this.backendError) return 'stale';
    if (sample.outage) return 'offline';
    if (sample.status === 'ok' && [...(this.alertStates.get(id)?.values() ?? [])].some(state => state.active)) return 'alert';
    return sample.status === 'ok' && sample.snapshot ? 'live' : 'stale';
  }

  private hostName(id: number): string {
    return this.samples.get(id)?.name || this.tabs.find(tab => tab.tab === id)?.name || `#${id}`;
  }

  private filteredHosts(): number[] {
    const query = this.search.trim().toLocaleLowerCase();
    const rank: Record<string, number> = { offline: 0, alert: 1, stale: 2, waiting: 3, paused: 4, live: 5 };
    const value = (id: number): number => {
      const sample = this.samples.get(id);
      const snap = ['live', 'alert'].includes(this.hostState(id)) ? sample?.snapshot : null;
      const reading = this.sort === 'cpu' ? snap?.cpu.percent : this.sort === 'mem' ? snap?.memory?.percent : snap?.disk_max_percent;
      return typeof reading === 'number' && Number.isFinite(reading) ? reading : -Infinity;
    };
    return this.selectedHosts.filter(id => {
      const state = this.hostState(id);
      const sample = this.samples.get(id);
      const tab = this.tabs.find(item => item.tab === id);
      const name = [this.hostName(id), sample?.host, sample?.snapshot?.hostname, sample?.snapshot?.primary_ip, tab?.host].join(' ').toLocaleLowerCase();
      return (!query || name.includes(query)) && (this.filter === 'all' || this.filter === state || (this.filter === 'attention' && (state === 'stale' || state === 'offline' || state === 'alert')));
    }).sort((a, b) => {
      const primary = this.sort === 'status' ? rank[this.hostState(a)]! - rank[this.hostState(b)]!
        : this.sort === 'name' ? 0 : value(b) - value(a);
      return (Number.isNaN(primary) ? 0 : primary) || this.hostName(a).localeCompare(this.hostName(b)) || a - b;
    });
  }

  private fleetSummary(): HTMLElement {
    const summary = this.element('section', 'monitor-fleet-summary');
    summary.setAttribute('aria-label', this.t('Fleet summary'));
    for (const [state, label] of [['live', 'Live'], ['paused', 'Paused'], ['waiting', 'Waiting for sample'], ['stale', 'Stale / unavailable'], ['offline', 'Offline'], ['alert', 'Resource alert']] as const) {
      const count = this.selectedHosts.filter(id => this.hostState(id) === state).length;
      const item = this.element('span', `monitor-fleet-item monitor-fleet-${state}`);
      item.append(this.element('strong', '', String(count)), this.element('span', '', this.t(label)));
      summary.append(item);
    }
    for (const [metric, label] of [['cpu', 'CPU'], ['mem', 'RAM'], ['disk', 'Disk']] as const) {
      let highest: { id: number; value: number } | null = null;
      for (const id of this.selectedHosts) {
        const snapshot = ['live', 'alert'].includes(this.hostState(id)) ? this.samples.get(id)?.snapshot : null;
        const value = metric === 'cpu' ? snapshot?.cpu.percent : metric === 'mem' ? snapshot?.memory?.percent : snapshot?.disk_max_percent;
        if (typeof value === 'number' && Number.isFinite(value) && (!highest || value > highest.value)) highest = { id, value };
      }
      if (highest) {
        const item = this.element('span', 'monitor-fleet-item monitor-fleet-peak');
        item.append(this.element('strong', '', `${this.t(label)} ${highest.value.toFixed(1)}%`), this.element('span', '', this.hostName(highest.id)));
        summary.append(item);
      }
    }
    return summary;
  }

  private renderContent(): void {
    const active = this.doc.activeElement as HTMLElement | null;
    const focusKey = active && this.content.contains(active) ? active.dataset.monitorFocus : undefined;
    this.overviewTools.hidden = this.picking || !this.overview || !this.selected.size;
    this.content.replaceChildren();
    if (this.configKey && this.configDraft) this.content.append(this.renderConfigPanel());
    if (!this.selected.size) {
      this.content.append(this.element('p', 'monitor-empty', this.t('Choose servers to start monitoring.')));
      return;
    }
    if (this.overview) this.content.append(this.fleetSummary());
    const ids = this.overview ? this.filteredHosts() : [this.current];
    if (!ids.length && this.overview) this.content.append(this.element('p', 'monitor-empty', this.t('No servers match the current filters.')));
    const grid = this.element('div', this.overview ? 'monitor-grid' : 'monitor-detail');
    for (const id of ids) grid.append(this.renderCard(id, this.samples.get(id)));
    this.content.append(grid);
    if (focusKey) {
      const replacement = [...this.content.querySelectorAll<HTMLElement>('[data-monitor-focus]')]
        .find(node => node.dataset.monitorFocus === focusKey);
      replacement?.focus({ preventScroll: true });
    }
    this.renderStatus();
  }

  private renderCard(id: number, sample?: MonitorSample): HTMLElement {
    const snapshot = (sample?.status === 'ok' ? sample.snapshot : null) ?? sample?.stale_snapshot ?? null;
    const paused = this.paused || this.isHostPaused(id);
    const hostPaused = this.isHostPaused(id);
    const stale = Boolean(this.backendError) || !sample || sample.status !== 'ok';
    const outage = Boolean(sample?.outage) && !paused;
    const resourceAlert = !paused && !stale && this.hostState(id) === 'alert';
    const card = this.element('article', `monitor-card${stale ? ' monitor-stale' : ''}${outage ? ' monitor-outage' : ''}${resourceAlert ? ' monitor-resource-alert' : ''}${paused ? ' monitor-paused' : ''}`);
    const header = this.element('header', 'monitor-card-header');
    const identity = this.element('div', 'monitor-identity');
    const title = this.element('h3', '', sample?.name || this.tabs.find(tab => tab.tab === id)?.name || `#${id}`);
    identity.append(title, this.element('p', 'hint', snapshot?.primary_ip || sample?.host || ''));
    if (snapshot?.hostname) identity.append(this.element('small', 'hint', snapshot.hostname));
    const badge = this.element('span', `monitor-badge ${paused ? 'monitor-badge-paused' : outage || stale || resourceAlert ? 'monitor-badge-warn' : 'monitor-badge-ok'}`,
      this.t(paused ? 'Paused' : outage ? 'Offline' : !sample ? 'Waiting for sample' : stale ? 'Stale / unavailable' : resourceAlert ? 'Resource alert' : 'Live'));
    const actions = this.element('div', 'monitor-card-actions');
    const pause = this.button(hostPaused ? 'Resume' : 'Pause', () => void this.toggleHostPaused(id), 'btn tiny');
    pause.setAttribute('aria-label', this.t(hostPaused ? 'Resume monitoring this server' : 'Pause monitoring this server'));
    const configure = this.button('Configure', () => this.openConfig(id), 'btn tiny');
    const remove = this.button('Remove', () => {
      this.selected.delete(id); this.samples.delete(id); this.history.delete(id); this.alertStates.delete(id);
      if (this.current === id) this.current = this.selectedHosts[0] ?? 0;
      if (this.configKey === this.hostKey(id)) { this.configKey = null; this.configDraft = null; }
      this.render();
    }, 'btn tiny');
    remove.setAttribute('aria-label', this.t('Stop monitoring this server'));
    pause.dataset.monitorFocus = `${id}:pause`;
    configure.dataset.monitorFocus = `${id}:configure`;
    remove.dataset.monitorFocus = `${id}:remove`;
    actions.append(pause, configure, remove);
    const identityRow = this.element('div', 'monitor-identity-row');
    const serverIcon = this.element('span', 'monitor-server-icon', '▤');
    serverIcon.setAttribute('aria-hidden', 'true');
    identityRow.append(serverIcon, identity);
    header.append(identityRow, badge);
    card.append(header, actions);
    if (this.overview) {
      title.tabIndex = 0; title.setAttribute('role', 'button'); title.dataset.monitorFocus = `${id}:detail`;
      const detail = () => { this.current = id; this.overview = false; this.render(); };
      title.addEventListener('click', detail);
      title.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); detail(); } });
    }
    if (outage && (sample?.outage_duration_text || sample?.outage_since_ms)) {
      const duration = sample.outage_duration_text ?? '0s';
      card.append(this.element('p', 'monitor-outage-strip', this.t('Offline for {duration}: {error}', {
        duration, error: sample.error || this.t('No error reported'),
      })));
    } else if (sample?.error) card.append(this.element('p', 'monitor-error', sample.error));
    if (paused) card.append(this.element('p', 'hint', this.t('Monitoring paused for this server.')));
    if (!snapshot) {
      card.append(this.element('p', 'hint', this.t(sample?.status === 'disconnected'
        ? 'Reconnect this server in its session tab, then refresh the monitor.'
        : 'CPU usage needs two samples. Waiting for telemetry…')));
      return card;
    }
    if (stale && sample?.last_good_sampled_at) {
      card.append(this.element('p', 'monitor-stale-time', this.t('Last successful sample: {time}', {
        time: new Date(sample.last_good_sampled_at).toLocaleTimeString(),
      })));
    }
    const sparklines = sample?.sparklines ?? {};
    const metrics = this.element('div', 'monitor-metrics');
    if (this.enabled(id, 'cpu')) {
      metrics.append(this.metric('CPU', snapshot.cpu.percent, snapshot.cpu.percent === null ? this.t('Waiting for two successful samples; reconnects and counter resets also reset CPU rates.') : snapshot.cpu.model || this.t('{count} logical CPUs', { count: snapshot.cpu.logical_count }), undefined, sparklines.cpu));
    }
    if (this.enabled(id, 'mem')) {
      metrics.append(this.metric('RAM', snapshot.memory?.percent ?? null, snapshot.memory
        ? `${formatBytes(snapshot.memory.used_bytes)} / ${formatBytes(snapshot.memory.total_bytes)}` : this.t('Unavailable'), undefined, sparklines.mem));
    }
    if (this.enabled(id, 'swap')) {
      metrics.append(this.metric('Swap', snapshot.swap?.percent ?? null, snapshot.swap
        ? `${formatBytes(snapshot.swap.used_bytes)} / ${formatBytes(snapshot.swap.total_bytes)}` : this.t('Unavailable'), undefined, sparklines.swap));
    }
    if (this.enabled(id, 'disk')) {
      metrics.append(this.metric('Disk', snapshot.disk_max_percent ?? null, snapshot.disks.length ? [...snapshot.disks].sort((a, b) => b.percent - a.percent).slice(0, 2).map(disk => `${disk.mount} · ${disk.percent.toFixed(1)}%`).join(' / ') : this.t('Unavailable'), undefined, sparklines.disk));
    }
    if (this.enabled(id, 'load')) {
      const load = snapshot.load_average[0] ?? null;
      metrics.append(this.scalarMetric('Load 1m', load === null ? this.t('N/A') : load.toFixed(2), sparklines.load,
        snapshot.load_average.map(n => n.toFixed(2)).join(', ') || this.t('Unavailable')));
    }
    if (this.enabled(id, 'net')) {
      const network = snapshot.network;
      const rxText = network?.rx_rate_text || this.t('N/A');
      const txText = network?.tx_rate_text || this.t('N/A');
      metrics.append(this.scalarMetric('Net in', rxText, sparklines.net_in,
        network && network.rx_bytes_per_sec === null ? this.t('Waiting for two successful samples; reconnects and counter resets also reset network rates.') : network ? this.t('Total received: {bytes}', { bytes: formatBytes(network.rx_bytes_total) }) : this.t('Network telemetry is unavailable.')));
      metrics.append(this.scalarMetric('Net out', txText, sparklines.net_out,
        network && network.tx_bytes_per_sec === null ? this.t('Waiting for two successful samples; reconnects and counter resets also reset network rates.') : network ? this.t('Total sent: {bytes}', { bytes: formatBytes(network.tx_bytes_total) }) : this.t('Network telemetry is unavailable.')));
    }
    const gpus = snapshot.gpus;
    if (this.enabled(id, 'gpu')) {
      metrics.append(this.metric('GPU', snapshot.gpu_mean_percent ?? null, gpus.length ? this.t('{count} GPUs · mean reported usage', { count: gpus.length }) : this.t('No GPU telemetry'), undefined, sparklines.gpu));
      const totalPower = snapshot.gpu_total_power_watts ?? null;
      if (totalPower !== null) metrics.append(this.element('p', 'monitor-power', this.t('GPU power: {watts} W reported', { watts: totalPower.toFixed(1) })));
    }
    for (const reading of snapshot.custom ?? []) metrics.append(this.customReading(reading, sparklines));
    card.append(metrics);
    if (!this.overview) this.renderDetail(card, snapshot, id);
    else if (snapshot.warnings.length) card.append(this.element('p', 'hint monitor-warning', snapshot.warnings.map(warning => this.t(warning)).join(' ')));
    if (sample) card.append(this.element('footer', 'monitor-card-footer hint', `${sample.latency_ms} ms · ${new Date(sample.sampled_at).toLocaleTimeString()}`));
    return card;
  }

  private metric(label: string, value: number | null, description: string, fill = value, sparklinePoints?: string): HTMLElement {
    const wrapper = this.element('div', 'monitor-metric');
    if (['CPU', 'RAM', 'Swap', 'Disk', 'GPU'].includes(label)) wrapper.classList.add(`monitor-metric-${label.toLowerCase()}`);
    const heading = this.element('div', 'monitor-metric-label');
    heading.append(this.element('strong', '', this.t(label)), this.element('span', '', value === null ? this.t('N/A') : `${value.toFixed(1)}%`));
    const track = this.element('div', 'monitor-meter');
    track.setAttribute('role', 'meter'); track.setAttribute('aria-label', this.t(label));
    track.setAttribute('aria-valuemin', '0'); track.setAttribute('aria-valuemax', '100');
    if (value !== null) track.setAttribute('aria-valuenow', String(Math.round(value * 10) / 10));
    track.setAttribute('aria-valuetext', value === null ? this.t('Unavailable') : `${value.toFixed(1)}%`);
    const bar = this.element('span', fill !== null && fill >= 90 ? 'monitor-meter-fill monitor-meter-hot' : 'monitor-meter-fill');
    bar.style.width = `${fill === null ? 0 : Math.max(0, Math.min(100, fill))}%`;
    track.append(bar);
    wrapper.append(heading, track);
    if (sparklinePoints) wrapper.append(this.sparkline(sparklinePoints, label));
    wrapper.append(this.element('small', 'hint', description));
    return wrapper;
  }

  private scalarMetric(label: string, valueText: string, sparklinePoints: string | undefined, description: string): HTMLElement {
    const wrapper = this.element('div', 'monitor-metric monitor-scalar');
    const heading = this.element('div', 'monitor-metric-label');
    heading.append(this.element('strong', '', this.t(label)), this.element('span', '', valueText));
    wrapper.append(heading);
    if (sparklinePoints) wrapper.append(this.sparkline(sparklinePoints, label));
    wrapper.append(this.element('small', 'hint', description));
    return wrapper;
  }

  private customReading(reading: MonitorCustomReading, sparklines: Record<string, string>): HTMLElement {
    const wrapper = this.element('div', `monitor-metric monitor-custom${reading.error ? ' monitor-custom-error' : ''}`);
    const heading = this.element('div', 'monitor-metric-label');
    const value = reading.display_text || reading.text || this.t('N/A');
    heading.append(this.element('strong', '', reading.name), this.element('span', reading.display === 'big_number' ? 'monitor-big-number' : '', value));
    wrapper.append(heading);
    if (reading.error) wrapper.append(this.element('small', 'monitor-error', reading.error));
    const points = sparklines[`custom:${reading.id}`];
    if (reading.display === 'sparkline' && points) wrapper.append(this.sparkline(points, reading.name));
    return wrapper;
  }

  private sparkline(points: string, label: string): SVGSVGElement {
    const svg = this.doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 400 48'); svg.setAttribute('class', 'monitor-sparkline');
    svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', `${this.t('Recent trend')}: ${this.t(label)}`);
    const line = this.doc.createElementNS('http://www.w3.org/2000/svg', 'polyline');
    line.setAttribute('points', points); line.setAttribute('fill', 'none'); line.setAttribute('stroke', 'currentColor'); line.setAttribute('stroke-width', '2');
    svg.append(line); return svg;
  }

  private recordHistory(sample: MonitorSample): void {
    const now = Date.now();
    const snap = sample.status === 'ok' ? sample.snapshot : null;
    const valid = (value: number | null | undefined): number | null => typeof value === 'number' && Number.isFinite(value) ? value : null;
    const series = this.history.get(sample.tab) ?? [];
    const previous = series.at(-1);
    if (previous && now - previous.time > Math.max(2 * (this.interval + this.timeout) * 1000, 10_000)) {
      series.push({ time: previous.time + 1, cpu: null, mem: null, disk: null });
    }
    series.push({ time: now, cpu: valid(snap?.cpu.percent), mem: valid(snap?.memory?.percent), disk: valid(snap?.disk_max_percent) });
    while (series.length > 900 || (series.length && series[0]!.time < now - 15 * 60_000)) series.shift();
    this.history.set(sample.tab, series);
  }

  private renderHistory(id: number): HTMLElement {
    const section = this.element('section', 'monitor-section monitor-history');
    section.append(this.element('h4', '', this.t('Recent resource history')));
    const label = this.element('label', 'monitor-history-range');
    label.append(this.element('span', '', this.t('Time range')));
    const select = this.element('select', 'input-field');
    for (const minutes of [1, 5, 15]) {
      const option = this.element('option', '', this.t('{count} minutes', { count: minutes })); option.value = String(minutes); select.append(option);
    }
    select.value = String(this.historyMinutes);
    select.dataset.monitorFocus = `${id}:history`;
    select.addEventListener('change', () => { this.historyMinutes = Number(select.value); this.renderContent(); });
    label.append(select); section.append(label);
    section.append(this.element('p', 'hint', this.t('Session-only history, up to 15 minutes or 900 samples per server. Gaps indicate unavailable data.')));
    const series = this.history.get(id) ?? [];
    const end = Date.now(); const start = end - this.historyMinutes * 60_000;
    const points = series.filter(point => point.time >= start && point.time <= end);
    if (points.length < 2) {
      section.append(this.element('p', 'hint', this.t('Waiting for more samples.')));
      return section;
    }
    for (const [key, title] of [['cpu', 'CPU'], ['mem', 'RAM'], ['disk', 'Disk']] as const) {
      const wrapper = this.element('div', `monitor-history-chart monitor-history-${key}`);
      wrapper.append(this.element('strong', '', this.t(title)));
      const svg = this.doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('viewBox', '0 0 400 100'); svg.setAttribute('preserveAspectRatio', 'none');
      svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', this.t('{metric} history, 0 to 100 percent', { metric: this.t(title) }));
      let line: string[] = [];
      const flush = (): void => {
        if (line.length > 1) {
          const polyline = this.doc.createElementNS('http://www.w3.org/2000/svg', 'polyline');
          polyline.setAttribute('points', line.join(' ')); polyline.setAttribute('fill', 'none');
          polyline.setAttribute('stroke', 'currentColor'); polyline.setAttribute('stroke-width', '2');
          polyline.setAttribute('vector-effect', 'non-scaling-stroke'); svg.append(polyline);
        }
        line = [];
      };
      for (const point of points) {
        const value = point[key];
        if (value === null) { flush(); continue; }
        line.push(`${((point.time - start) / (end - start) * 400).toFixed(1)},${(100 - Math.max(0, Math.min(100, value))).toFixed(1)}`);
      }
      flush(); wrapper.append(svg); section.append(wrapper);
    }
    return section;
  }

  private renderDetail(card: HTMLElement, snapshot: MonitorSnapshot, id: number): void {
    card.append(this.renderHistory(id));
    if (snapshot.uptime_seconds !== null) card.append(this.element('p', 'hint', this.t('Uptime: {seconds} s · Load: {load}', {
      seconds: Math.floor(snapshot.uptime_seconds), load: snapshot.load_average.map(n => n.toFixed(2)).join(', ') || this.t('N/A'),
    })));
    if (this.enabled(id, 'cpu')) {
      const cores = this.element('section', 'monitor-section');
      cores.append(this.element('h4', '', this.t('CPU cores')));
      const coreGrid = this.element('div', 'monitor-core-grid');
      for (const core of snapshot.cpu.cores) {
        const node = this.element('div', 'monitor-core');
        const label = `${core.socket === null ? '' : `S${core.socket} / `}C${core.core}`;
        node.title = core.threads.map(thread => `CPU ${thread.id}: ${thread.percent === null ? this.t('N/A') : `${thread.percent.toFixed(1)}%`}`).join('\n');
        node.append(this.element('small', '', label));
        for (const thread of core.threads) {
          const track = this.element('div', 'monitor-core-thread');
          const fill = this.element('span'); fill.style.height = `${thread.percent ?? 0}%`; track.append(fill); node.append(track);
        }
        coreGrid.append(node);
      }
      if (!snapshot.cpu.cores.length) coreGrid.append(this.element('p', 'hint', this.t('Per-core telemetry is unavailable.')));
      cores.append(coreGrid); card.append(cores);
    }
    if (this.enabled(id, 'disk')) {
      const disks = this.element('section', 'monitor-section');
      disks.append(this.element('h4', '', this.t('Mounted filesystems')));
      for (const disk of snapshot.disks) disks.append(this.metric(disk.mount, disk.percent,
        `${disk.device} · ${formatBytes(disk.used_bytes)} / ${formatBytes(disk.total_bytes)} · ${formatBytes(disk.available_bytes)} ${this.t('available')}`));
      if (!snapshot.disks.length) disks.append(this.element('p', 'hint', this.t('Disk telemetry is unavailable.')));
      card.append(disks);
    }
    if (this.enabled(id, 'net')) {
      const network = this.element('section', 'monitor-section');
      network.append(this.element('h4', '', this.t('Network interfaces')));
      for (const iface of snapshot.network?.interfaces ?? []) {
        const row = this.element('div', 'monitor-interface');
        row.append(this.element('strong', '', iface.name),
          this.element('span', '', `${this.t('Net in')}: ${iface.rx_rate_text || this.t('N/A')}`),
          this.element('span', '', `${this.t('Net out')}: ${iface.tx_rate_text || this.t('N/A')}`));
        network.append(row);
      }
      if (!snapshot.network?.interfaces?.length) network.append(this.element('p', 'hint', this.t('Per-interface network telemetry is unavailable.')));
      card.append(network);
    }
    if (this.enabled(id, 'gpu')) {
      const gpuSection = this.element('section', 'monitor-section');
      gpuSection.append(this.element('h4', '', this.t('GPU usage')));
      if (snapshot.cuda_version) gpuSection.append(this.element('p', 'hint', `CUDA ${snapshot.cuda_version}`));
      const gpuGrid = this.element('div', this.compact ? 'monitor-gpu-grid monitor-gpu-compact' : 'monitor-gpu-grid');
      for (const gpu of snapshot.gpus) gpuGrid.append(this.renderGpu(gpu));
      if (!snapshot.gpus.length) gpuSection.append(this.element('p', 'hint', this.t('No GPU telemetry: install/vendor-enable nvidia-smi, amd-smi or rocm-smi, or this server has no supported GPU.')));
      gpuSection.append(gpuGrid);
      for (const warning of snapshot.warnings) gpuSection.append(this.element('p', 'hint monitor-warning', this.t(warning)));
      card.append(gpuSection);
    }
  }

  private renderGpu(gpu: MonitorGpu): HTMLElement {
    const card = this.element('div', 'monitor-gpu-card');
    const header = this.element('div', 'monitor-gpu-heading');
    header.append(this.element('strong', '', `${gpu.vendor} ${gpu.index} · ${gpu.name || this.t('GPU')}`));
    if (gpu.pcie_generation !== null && gpu.pcie_width !== null) {
      const link = this.element('span', 'monitor-pcie', `PCIe Gen${gpu.pcie_generation} ×${gpu.pcie_width}`);
      link.style.color = `hsl(${gpu.pcie_quality_percent ?? 0} 65% 55%)`;
      link.title = this.t('Current link quality heuristic; the device maximum is not reported.');
      header.append(link);
    }
    card.append(header);
    card.append(this.metric('GPU', gpu.percent, gpu.driver ? `${this.t('Driver')} ${gpu.driver}` : this.t('Driver unavailable')));
    if (!this.compact) card.append(this.metric('VRAM', gpu.vram_percent ?? null,
      gpu.memory_used_bytes !== null && gpu.memory_total_bytes !== null ? `${formatBytes(gpu.memory_used_bytes)} / ${formatBytes(gpu.memory_total_bytes)}` : this.t('Unavailable')));
    const temperature = this.element('p', 'monitor-gpu-stat', `${this.t('Temperature')} (${this.t(gpu.temperature_sensor)}): ${gpu.temperature_c === null ? this.t('N/A') : `${gpu.temperature_c.toFixed(1)} °C`}${gpu.temperature_limit_c === null ? '' : ` / ${gpu.temperature_limit_c} °C`}`);
    card.append(temperature);
    const fill = gpu.thermal_fill_percent ?? null;
    if (fill !== null) {
      const track = this.element('div', 'monitor-meter monitor-thermal');
      track.setAttribute('role', 'img');
      track.setAttribute('aria-label', this.t('Thermal risk scale: normal temperatures fill slowly; the last quarter fills quickly.'));
      const bar = this.element('span', fill >= 80 ? 'monitor-meter-fill monitor-meter-hot' : 'monitor-meter-fill');
      bar.style.width = `${fill}%`; track.append(bar); card.append(track);
    }
    if (!this.compact || gpu.power_watts !== null) card.append(this.element('p', 'monitor-gpu-stat', `${this.t('Power')}: ${gpu.power_watts === null ? this.t('N/A') : `${gpu.power_watts.toFixed(1)} W`}${gpu.power_limit_watts === null ? '' : ` / ${gpu.power_limit_watts} W`}`));
    return card;
  }

  private openConfig(id: number): void {
    this.configKey = this.hostKey(id);
    this.configDraft = structuredClone(this.hostConfig(this.configKey));
    this.configApproved = false;
    this.renderContent();
  }

  private renderConfigPanel(): HTMLElement {
    const panel = this.element('section', 'monitor-config-panel');
    const draft = this.configDraft!;
    panel.append(this.element('h3', '', this.t('Server metrics')), this.element('p', 'hint', this.configKey ?? ''));
    const metrics = this.element('div', 'monitor-config-metrics');
    for (const metric of BUILTIN_METRICS) {
      const check = this.checkbox(METRIC_LABELS[metric], draft.enabled_metrics.includes(metric));
      check.input.addEventListener('change', () => {
        draft.enabled_metrics = check.input.checked
          ? [...draft.enabled_metrics, metric]
          : draft.enabled_metrics.filter(item => item !== metric);
      });
      metrics.append(check.wrapper);
    }
    panel.append(metrics);
    panel.append(this.element('h4', '', this.t('Resource alerts')));
    panel.append(this.element('p', 'hint', this.t('Leave a threshold blank to disable it. Alerts run only while this app is polling; unavailable readings reset the sustained period.')));
    const alerts = draft.resource_alerts ?? defaultResourceAlerts();
    draft.resource_alerts = alerts;
    const alertFields = this.element('div', 'monitor-settings-grid');
    for (const [key, label, min, max] of [
      ['cpu_percent', 'CPU threshold %', 0, 100], ['memory_percent', 'RAM threshold %', 0, 100],
      ['disk_percent', 'Disk threshold %', 0, 100], ['gpu_temperature_c', 'GPU temperature threshold °C', -50, 200],
    ] as const) {
      const field = this.numericInput(label, alerts[key] ?? 0, min, max, 1);
      field.input.value = alerts[key] === null ? '' : String(alerts[key]);
      field.input.placeholder = this.t('Off');
      field.input.addEventListener('input', () => { alerts[key] = field.input.value === '' ? null : field.input.valueAsNumber; });
      alertFields.append(field.wrapper);
    }
    const duration = this.numericInput('Sustained seconds', alerts.sustained_seconds, 0, 3600, 1);
    const cooldown = this.numericInput('Alert cooldown seconds', alerts.cooldown_seconds, 0, 86400, 1);
    duration.input.addEventListener('input', () => { alerts.sustained_seconds = duration.input.valueAsNumber; });
    cooldown.input.addEventListener('input', () => { alerts.cooldown_seconds = cooldown.input.valueAsNumber; });
    alertFields.append(duration.wrapper, cooldown.wrapper); panel.append(alertFields);
    panel.append(this.element('h4', '', this.t('Custom metrics')));
    panel.append(this.element('p', 'hint', this.t('Custom commands run on the remote server every poll. Add only commands you trust; output is capped and parsed as a number, regex capture, or text.')));
    const list = this.element('div', 'monitor-custom-list');
    draft.custom_metrics.forEach((metric, index) => list.append(this.renderCustomEditor(metric, index)));
    if (!draft.custom_metrics.length) list.append(this.element('p', 'hint', this.t('No custom metrics.')));
    panel.append(list);
    const add = this.button('Add custom metric', () => {
      if (draft.custom_metrics.length >= 8) { this.options.onError?.(this.t('At most {count} custom metrics are allowed per server.', { count: 8 })); return; }
      this.configApproved = false;
      draft.custom_metrics.push({ id: `m-${Date.now().toString(36)}-${this.customCounter++}`, name: '', command: '', parse: 'number', display: 'sparkline', unit: '' });
      this.renderContent();
    });
    const approval = this.checkbox('I approve running these custom commands on this server every poll.', this.configApproved);
    approval.wrapper.classList.add('monitor-repeat-approval');
    approval.input.addEventListener('change', () => { this.configApproved = approval.input.checked; });
    const actions = this.element('div', 'monitor-picker-actions');
    const cancel = this.button('Cancel', () => { this.configKey = null; this.configDraft = null; this.renderContent(); });
    const save = this.button('Apply server metrics', () => void this.saveConfig(), 'btn btn-primary');
    actions.append(add, cancel, save);
    panel.append(approval.wrapper, actions);
    return panel;
  }

  private renderCustomEditor(metric: MonitorCustomMetric, index: number): HTMLElement {
    const row = this.element('div', 'monitor-custom-editor');
    const name = this.element('input', 'input-field'); name.type = 'text'; name.value = metric.name; name.placeholder = this.t('Name');
    name.setAttribute('aria-label', this.t('Custom metric name'));
    name.addEventListener('input', () => { metric.name = name.value; });
    const command = this.element('textarea', 'input-field'); command.value = metric.command; command.rows = 2;
    command.placeholder = this.t('Remote command'); command.setAttribute('aria-label', this.t('Custom metric command'));
    command.addEventListener('input', () => { metric.command = command.value; });
    const parse = this.element('select', 'input-field'); parse.setAttribute('aria-label', this.t('Parse output'));
    for (const [value, label] of [['number', 'Number'], ['regex', 'Regex capture'], ['text', 'Raw text']] as const) {
      const option = this.element('option', '', this.t(label)); option.value = value; parse.append(option);
    }
    parse.value = metric.parse;
    const display = this.element('select', 'input-field'); display.setAttribute('aria-label', this.t('Display'));
    for (const [value, label] of [['sparkline', 'Sparkline'], ['big_number', 'Big number'], ['text', 'Text']] as const) {
      const option = this.element('option', '', this.t(label)); option.value = value; display.append(option);
    }
    display.value = metric.display;
    const unit = this.element('input', 'input-field'); unit.type = 'text'; unit.value = metric.unit; unit.placeholder = this.t('Unit');
    unit.setAttribute('aria-label', this.t('Custom metric unit'));
    unit.addEventListener('input', () => { metric.unit = unit.value; });
    const regex = this.element('input', 'input-field'); regex.type = 'text'; regex.value = metric.regex ?? '';
    regex.placeholder = this.t('Regex with one capture group'); regex.setAttribute('aria-label', this.t('Custom metric regex'));
    regex.hidden = metric.parse !== 'regex';
    regex.addEventListener('input', () => { metric.regex = regex.value; });
    parse.addEventListener('change', () => {
      metric.parse = parse.value as MonitorCustomMetric['parse'];
      regex.hidden = metric.parse !== 'regex';
      if (metric.parse === 'text') { metric.display = 'text'; display.value = 'text'; }
      display.disabled = metric.parse === 'text';
    });
    display.disabled = metric.parse === 'text';
    display.addEventListener('change', () => { metric.display = display.value as MonitorCustomMetric['display']; });
    const remove = this.button('Remove', () => { this.configApproved = false; this.configDraft?.custom_metrics.splice(index, 1); this.renderContent(); }, 'btn tiny');
    const onceApproval = this.checkbox('I approve running this command once on the remote server.', false);
    onceApproval.wrapper.classList.add('monitor-test-approval');
    for (const field of [name, command, parse, display, unit, regex]) {
      const revoke = (): void => {
        onceApproval.input.checked = false;
        this.configApproved = false;
        const repeatApproval = this.root.querySelector<HTMLInputElement>('.monitor-repeat-approval input');
        if (repeatApproval) repeatApproval.checked = false;
      };
      field.addEventListener('input', revoke);
      field.addEventListener('change', revoke);
    }
    const result = this.element('p', 'monitor-test-result hint');
    result.setAttribute('role', 'status');
    const test = this.button('Test command once', () => {
      if (!onceApproval.input.checked) { result.textContent = this.t('Approve this one-time remote command before testing.'); return; }
      const tab = this.selectedHosts.find(id => this.hostKey(id) === this.configKey);
      if (tab === undefined) { result.textContent = this.t('Select a connected server before testing.'); return; }
      const draft = structuredClone(metric);
      onceApproval.input.checked = false;
      test.disabled = true;
      result.textContent = this.t('Running the command once on the remote server…');
      void this.options.transport.post<{ success: boolean; reading?: MonitorCustomReading }>('/api/monitor/test-custom',
        { tab, timeout: this.timeout, metric: draft, approved: true })
        .then(reply => {
          if (!reply.success || !reply.reading) throw new Error(this.t('The custom metric test failed.'));
          result.textContent = reply.reading.error || reply.reading.display_text || reply.reading.text || this.t('N/A');
        }).catch(error => { result.textContent = String((error as Error)?.message ?? error); })
        .finally(() => { test.disabled = false; });
    });
    row.append(name, command, parse, display, unit, regex, remove, onceApproval.wrapper, test, result);
    return row;
  }

  private async saveConfig(): Promise<void> {
    if (!this.configKey || !this.configDraft) return;
    const draft = this.configDraft;
    if (draft.custom_metrics.length && !this.configApproved) {
      this.options.onError?.(this.t('Approve the custom commands before applying them.'));
      return;
    }
    const alerts = draft.resource_alerts ?? defaultResourceAlerts();
    for (const [value, min, max] of [[alerts.cpu_percent, 0, 100], [alerts.memory_percent, 0, 100],
      [alerts.disk_percent, 0, 100], [alerts.gpu_temperature_c, -50, 200]] as const) {
      if (value !== null && (!Number.isFinite(value) || value < min || value > max)) {
        this.options.onError?.(this.t('Resource alert threshold is out of range.')); return;
      }
    }
    if (!Number.isInteger(alerts.sustained_seconds) || alerts.sustained_seconds < 0 || alerts.sustained_seconds > 3600 ||
        !Number.isInteger(alerts.cooldown_seconds) || alerts.cooldown_seconds < 0 || alerts.cooldown_seconds > 86400) {
      this.options.onError?.(this.t('Resource alert duration or cooldown is out of range.')); return;
    }
    for (const metric of draft.custom_metrics) {
      if (!metric.name.trim() || !metric.command.trim()) { this.options.onError?.(this.t('A custom metric name and command are required.')); return; }
      if (metric.parse === 'regex' && !(metric.regex ?? '').trim()) { this.options.onError?.(this.t('A regex custom metric needs a pattern.')); return; }
    }
    const next = { ...this.document, hosts: { ...this.document.hosts, [this.configKey]: draft } };
    if (await this.saveDocument(next)) {
      this.configKey = null; this.configDraft = null; this.configApproved = false;
      this.alertStates.clear();
      this.render(); this.requestPoll();
    }
  }

  private async toggleHostPaused(id: number): Promise<void> {
    const key = this.hostKey(id);
    const config = this.hostConfig(key);
    const next = { ...this.document, hosts: { ...this.document.hosts, [key]: { ...config, paused: !config.paused } } };
    if (await this.saveDocument(next)) {
      this.resetResourceAlerts(id);
      this.render();
      if (!config.paused) this.stopTimer(); else this.requestPoll();
    }
  }

  private resetResourceAlerts(id?: number): void {
    for (const [tab, states] of this.alertStates) {
      if (id !== undefined && tab !== id) continue;
      for (const state of states.values()) { state.since = null; state.active = false; }
    }
  }

  private evaluateResourceAlerts(sample: MonitorSample): void {
    const config = this.hostConfig(this.hostKey(sample.tab)).resource_alerts;
    const snapshot = sample.status === 'ok' && !this.isHostPaused(sample.tab) ? sample.snapshot : null;
    if (!config || !snapshot) { this.resetResourceAlerts(sample.tab); return; }
    const temperatures = snapshot.gpus.map(gpu => gpu.temperature_c).filter((n): n is number => typeof n === 'number' && Number.isFinite(n));
    const readings: [string, string, number | null | undefined, number | null][] = [
      ['cpu', 'CPU', snapshot.cpu.percent, config.cpu_percent],
      ['memory', 'RAM', snapshot.memory?.percent, config.memory_percent],
      ['disk', 'Disk', snapshot.disk_max_percent, config.disk_percent],
      ['temperature', 'GPU temperature', temperatures.length ? Math.max(...temperatures) : null, config.gpu_temperature_c],
    ];
    const now = Date.now();
    const states = this.alertStates.get(sample.tab) ?? new Map();
    for (const [key, label, value, limit] of readings) {
      const state = states.get(key) ?? { since: null, last: now, lastNotice: null, active: false };
      if (now - state.last > Math.max(10_000, (this.interval + this.timeout) * 2000)) { state.since = null; state.active = false; }
      state.last = now;
      if (limit === null || typeof value !== 'number' || !Number.isFinite(value)) {
        state.since = null; state.active = false;
      } else if (value < limit) {
        if (state.active) this.options.onNotice?.(this.t('{name}: {metric} recovered.', { name: sample.name, metric: this.t(label) }), 'success');
        state.since = null; state.active = false;
      } else {
        state.since ??= now;
        if (!state.active && now - state.since >= config.sustained_seconds * 1000 &&
            (state.lastNotice === null || now - state.lastNotice >= config.cooldown_seconds * 1000)) {
          state.active = true; state.lastNotice = now;
          this.options.onNotice?.(this.t('{name}: {metric} is {value} (threshold {limit}).', {
            name: sample.name, metric: this.t(label), value: value.toFixed(1), limit,
          }), 'warn');
        }
      }
      states.set(key, state);
    }
    this.alertStates.set(sample.tab, states);
  }

  private notifyOutage(sample: MonitorSample): void {
    if (sample.notice_tone === 'warn') {
      this.options.onNotice?.(this.t('{name} is offline: {error}', { name: sample.name, error: sample.error || this.t('No error reported') }), 'warn');
    } else if (sample.notice_tone === 'success') {
      this.options.onNotice?.(this.t('{name} recovered.', { name: sample.name }), 'success');
    }
    if (sample.should_beep) {
      this.options.playAlert?.();
    }
  }

  private async openShell(): Promise<void> {
    if (!this.selected.size || this.picking) return;
    if (!this.selected.has(this.current)) this.current = this.selectedHosts[0]!;
    const id = this.current;
    this.pause();
    try { await this.options.openTerminal(id); }
    catch (error) { this.options.onError?.(String((error as Error)?.message ?? error)); this.resume(); }
  }
}

/**
 * Byte counts as one short string. Exported because the terminal's transfer line
 * reports the same numbers the monitor does, and two formatters would eventually
 * disagree about whether a size is "1.5 MiB" or "1.50 MiB".
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'N/A';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = bytes; let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`;
}

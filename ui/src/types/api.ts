export type ProtocolScheme =
  | 'sftp'
  | 'scp'
  | 'ssh'
  | 'ftp'
  | 'ftps'
  | 'ftpes'
  | 'dav'
  | 'davs'
  | 'webdav'
  | 'webdavs'
  | 's3'
  | 'local'
  | 'rdp'
  | 'x2go';

export interface TunnelConfig {
  enabled: boolean;
  host: string;
  port: number;
  username: string;
  keyfile?: string;
  hostkey: string;
  local_port: number;
}

export interface SessionConfig {
  name: string;
  protocol: ProtocolScheme;
  host: string;
  port: number;
  username: string;
  keyfile?: string;
  hostkey: string;
  initial_dir: string;
  local_dir: string;
  tunnel?: TunnelConfig;
}

export interface FileEntry {
  name: string;
  size: number;
  is_dir: boolean;
  is_symlink: boolean;
  broken_link: boolean;
  date: string;
  mtime: number;
  permissions: string;
  owner?: string;
  group?: string;
}

export type LocalRootKind = 'posix' | 'drive' | 'unc' | 'app_private' | 'saf_tree';

export interface LocalRootEntry {
  path: string;
  label: string;
  kind: LocalRootKind;
  read_only: boolean;
}

export interface LocalRootsResponse {
  roots: LocalRootEntry[];
}

export interface LocalListResponse {
  success: boolean;
  path: string;
  entries: FileEntry[];
}

export type TransferMode = 'binary' | 'ascii' | 'automatic';

export interface UserPreferences {
  preset: string;
  preset_overrides?: string[];
  transfer: TransferMode;
  filemask: string;
  speed: number;
  resumesupport: string;
  resume: boolean;
  preserve_time: boolean;
  newer_only: boolean;
  append: boolean;
  no_permissions: boolean;
  priority: boolean;
  confirm_overwrite: boolean;
  confirm_delete: boolean;
  permissions: string;
  preserve_time_dirs: boolean;
  xml_log_enabled: boolean;
  xml_log_path?: string;
  custom_install_scripts?: Record<string, string>;
}

export interface TabSummary {
  id: number;
  name: string;
  connected: boolean;
  is_local: boolean;
  is_desktop: boolean;
  can_install_ssh_key: boolean;
  protocol: ProtocolScheme | string;
  local_dir: string;
  remote_dir: string;
  other_local_dir: string;
  session?: SessionConfig;
  site: string | null;
  observed_hostkey: string;
  error: string;
}

export const DESKTOP_PROTOCOLS: ProtocolScheme[] = ['rdp', 'x2go'];
export function isDesktopProtocol(p?: ProtocolScheme): boolean {
  return !!p && (DESKTOP_PROTOCOLS as string[]).includes(p);
}

export interface DesktopInstallScriptResponse {
  success: boolean;
  kind: string;
  target?: string;
  package: string;
  description: string;
  probe_command: string;
  install_script: string;
  default_install_script?: string;
  is_custom?: boolean;
  xfce_install_script?: string;
  default_xfce_install_script?: string;
  xfce_is_custom?: boolean;
}

export interface DesktopInstallScriptMutationRequest {
  kind?: string;
  target?: string;
  script?: string;
  reset?: boolean;
}

export interface DesktopCheckRequest {
  tab?: number;
  via_tab?: number;
  host?: string;
  port?: number;
  kind?: string;
  protocol?: string;
}

export interface DesktopCheckPrompt {
  title: string;
  body: string;
  install_script: string;
  actions: string[];
}

export interface DesktopCheckResponse {
  success: boolean;
  available: boolean;
  checked: boolean;
  via_ssh?: boolean;
  via_tab?: number | null;
  /** The desktop environment detected on the server (X2Go probes only). */
  desktop?: string | null;
  /** Whether the desktop probe ran at all (X2Go probes only). */
  desktop_checked?: boolean;
  kind: string;
  host: string;
  port: number;
  package: string;
  description: string;
  probe_command: string;
  install_script: string;
  default_install_script?: string;
  is_custom?: boolean;
  xfce_install_script?: string;
  default_xfce_install_script?: string;
  xfce_is_custom?: boolean;
  reason: string;
  can_install: boolean;
  message?: string;
  error?: string;
  prompt?: DesktopCheckPrompt;
}

export interface MoshInstallScriptResponse {
  success: boolean;
  package: string;
  probe_command: string;
  install_script: string;
  default_install_script?: string;
  is_custom?: boolean;
  default_udp_ports: string;
}

export interface MoshInstallScriptMutationRequest {
  script?: string;
  reset?: boolean;
}

export interface DesktopInstallRequest {
  via_tab?: number;
  tab?: number;
  host?: string;
  kind?: string;
  protocol?: string;
  script?: string;
}

export interface DesktopInstallResponse {
  success: boolean;
  via_tab?: number;
  host: string;
  kind: string;
  package: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  now_available: boolean;
  install_script: string;
  message: string;
  error?: string;
}

export interface TransferQueueItem {
  id: number;
  tab_id: number | null;
  direction: string;
  label: string;
  detail: string;
  source: string;
  destination: string;
  local_path: string;
  remote_path: string;
  status: string;
  type: string;
  percent: number;
  bytes_done: number;
  bytes_transferred: number;
  bytes_total: number;
  progress: number;
  speed_bps: number;
  error: string | null;
  cleanup_error: string | null;
  retryable: boolean;
  retry_blocked_reason: string | null;
  upload_publication_state: string | null;
  delete_removed: number | null;
}

export interface PendingConflictSummary {
  operation_id: string;
  tab_id: number;
  direction: string;
  conflicts: string[];
  can_rename: boolean;
}

export interface TransfersListResponse {
  transfers: TransferQueueItem[];
  paused: boolean;
  pending_conflicts: PendingConflictSummary[];
}

export interface HostKeyChallenge {
  tab_id: number;
  role: 'destination' | 'tunnel';
  state: 'unknown' | 'changed';
  host: string;
  port: number;
  fingerprint: string;
}

export type HostPlatform = 'linux' | 'windows' | 'android' | 'unknown';

/** Wire contract returned by the native host before platform-only UI is enabled. */
export interface HostCapabilitiesResponse {
  transport: 'tauri';
  platform: HostPlatform;
  nativeIpc: boolean;
  localRoots: boolean;
  safTrees: boolean;
  shareIntents: boolean;
  foregroundTransfers: boolean;
  fileDrop: boolean;
  nativeFileDrop: boolean;
  desktopLaunchers: boolean;
  terminal: boolean;
  backgroundTransfers: boolean;
  sshAgent: boolean;
  gssapi: boolean;
  gssapiKex: boolean;
  biometrics: boolean;
}

export interface StatusResponse {
  connected: boolean;
  active_tab: number | null;
  tabs: TabSummary[];
  local_dir: string;
  local_roots: LocalRootEntry[];
  remote_dir: string;
  other_local_dir: string;
  is_local: boolean;
  binary: string;
  paused: boolean;
  vault: string;
  preferences: UserPreferences;
  sessions_file: string;
  gssapi_available: boolean;
  supported_encodings: string[];
  external_editor_supported: boolean;
  protocol_default_ports: Record<string, number>;
}

export interface ApiEnvelope {
  method: string;
  path: string;
  body?: unknown;
}

export interface ApiReply<T = unknown> {
  status: number;
  payload: T;
}

export interface TransportEventMap {
  'transfers:updated': { transfers: TransferQueueItem[] };
  'terminal:output': { tab_id: number; data: string };
  'native:file-drop': { paths: string[] };
}

export interface MonitorCpuThread { id: number; percent: number | null }
export interface MonitorCpuCore {
  socket: number | null;
  core: number;
  threads: MonitorCpuThread[];
}
export interface MonitorCpu {
  model: string;
  logical_count: number;
  percent: number | null;
  cores: MonitorCpuCore[];
}
export interface MonitorMemory {
  total_bytes: number;
  used_bytes: number;
  available_bytes: number;
  percent: number;
}
export interface MonitorDisk {
  device: string;
  mount: string;
  total_bytes: number;
  used_bytes: number;
  available_bytes: number;
  percent: number;
}
export interface MonitorGpu {
  index: number;
  vendor: string;
  name: string;
  percent: number | null;
  memory_used_bytes: number | null;
  memory_total_bytes: number | null;
  vram_percent?: number | null;
  power_watts: number | null;
  power_limit_watts: number | null;
  temperature_c: number | null;
  temperature_limit_c: number | null;
  thermal_fill_percent?: number | null;
  temperature_sensor: string;
  driver: string;
  pcie_generation: number | null;
  pcie_width: number | null;
  pcie_quality_percent?: number | null;
}
export interface MonitorSwap {
  total_bytes: number;
  used_bytes: number;
  free_bytes: number;
  percent: number;
}
export interface MonitorNetworkInterface {
  name: string;
  rx_bytes_total: number;
  tx_bytes_total: number;
  rx_bytes_per_sec: number | null;
  tx_bytes_per_sec: number | null;
  rx_rate_text: string;
  tx_rate_text: string;
}
export interface MonitorNetwork {
  rx_bytes_total: number;
  tx_bytes_total: number;
  rx_bytes_per_sec: number | null;
  tx_bytes_per_sec: number | null;
  rx_rate_text?: string;
  tx_rate_text?: string;
  interfaces?: MonitorNetworkInterface[];
}
export type MonitorMetricParse = 'number' | 'regex' | 'text';
export type MonitorMetricDisplay = 'sparkline' | 'big_number' | 'text';
export type MonitorBuiltinMetric = 'cpu' | 'mem' | 'swap' | 'disk' | 'load' | 'net' | 'gpu';
export interface MonitorCustomMetric {
  id: string;
  name: string;
  command: string;
  parse: MonitorMetricParse;
  regex?: string | null;
  display: MonitorMetricDisplay;
  unit: string;
}
export interface MonitorCustomReading {
  id: string;
  name: string;
  parse: MonitorMetricParse;
  display: MonitorMetricDisplay;
  unit: string;
  value: number | null;
  text: string;
  display_text?: string;
  error: string;
}
export interface MonitorSnapshot {
  hostname: string;
  primary_ip: string;
  uptime_seconds: number | null;
  load_average: number[];
  cpu: MonitorCpu;
  memory: MonitorMemory | null;
  swap?: MonitorSwap | null;
  network?: MonitorNetwork | null;
  disks: MonitorDisk[];
  disk_max_percent?: number | null;
  gpus: MonitorGpu[];
  gpu_mean_percent?: number | null;
  gpu_total_power_watts?: number | null;
  cuda_version: string;
  custom?: MonitorCustomReading[];
  warnings: string[];
}
export interface MonitorSample {
  tab: number;
  key?: string;
  name: string;
  host: string;
  port: number;
  protocol: string;
  status: 'ok' | 'error' | 'disconnected' | 'unsupported' | 'busy';
  sampled_at: number;
  latency_ms: number;
  error: string;
  snapshot: MonitorSnapshot | null;
  stale_snapshot?: MonitorSnapshot | null;
  last_good_sampled_at?: number | null;
  history?: Record<string, number[]>;
  sparklines?: Record<string, string>;
  consecutive_failures?: number;
  outage_since_ms?: number | null;
  outage_duration_text?: string | null;
  outage?: boolean;
  outage_started?: boolean;
  recovered?: boolean;
  notice_tone?: 'warn' | 'success' | null;
  should_beep?: boolean;
}
export interface MonitorTabCandidate {
  tab: number;
  name: string;
  host: string;
  port: number;
  protocol: ProtocolScheme;
  site: string | null;
  key?: string;
}
export interface MonitorSiteCandidate {
  name: string;
  host: string;
  port: number;
  protocol: ProtocolScheme;
  key?: string;
}
export interface MonitorHostsResponse {
  success: boolean;
  tabs: MonitorTabCandidate[];
  sites: MonitorSiteCandidate[];
  max_hosts: number;
  default_interval: number;
  default_timeout: number;
}
export interface MonitorSampleResponse { success: boolean; samples: MonitorSample[] }
export interface MonitorSettings {
  interval_secs: number;
  connect_timeout_secs: number;
  poll_timeout_secs: number;
  outage_threshold: number;
  notify_on_outage: boolean;
  beep_on_outage: boolean;
  beep_cooldown_secs: number;
}
export interface MonitorResourceAlerts {
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
  gpu_temperature_c: number | null;
  sustained_seconds: number;
  cooldown_seconds: number;
}
export interface MonitorHostConfig {
  enabled_metrics: MonitorBuiltinMetric[];
  custom_metrics: MonitorCustomMetric[];
  paused: boolean;
  resource_alerts?: MonitorResourceAlerts;
}
export interface MonitorSettingsDocument {
  version: number;
  settings: MonitorSettings;
  hosts: Record<string, MonitorHostConfig>;
}
export interface MonitorSettingsResponse { success: boolean; document: MonitorSettingsDocument; error?: string }

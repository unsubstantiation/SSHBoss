//! Linux server telemetry over an existing authenticated SSH channel.
//! The built-in probe is fixed and read-only. User-approved custom metrics are
//! isolated in subshells and delimited by a per-poll nonce. CPU and network
//! rates use counter deltas, so the first poll reports unknown rather than a
//! fabricated percentage.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use sshboss_proto::ssh::SshConnection;
use sshboss_types::date::unix_now_ms;
use sshboss_types::{
    MonitorCpu, MonitorCpuCore, MonitorCpuThread, MonitorCustomMetric, MonitorCustomReading,
    MonitorDisk, MonitorGpu, MonitorMemory,
    MonitorHistoryPoint, MonitorMetricParse, MonitorNetwork, MonitorNetworkInterface, MonitorSample, MonitorSettings, MonitorSettingsDocument,
    MonitorSnapshot, MonitorSwap,
};
#[cfg(test)]
use sshboss_types::MonitorMetricDisplay;
use serde_json::Value;

pub const MAX_HOSTS: usize = 32;
/// History is kept for the last hour of samples (by sample time), and at
/// most this many points per series — the count cap binds only when the
/// poll interval is far below the 5 s default.
pub const HISTORY_WINDOW_MS: u64 = 3_600_000;
pub const MAX_HISTORY_POINTS: usize = 3600;
/// Persisted history is trimmed to this window per server, so the store
/// stays small even at the fastest poll interval.
pub const PERSISTED_HISTORY_WINDOW_MS: u64 = 900_000;
const MAX_PERSISTED_HISTORY_KEYS: usize = 64;
const MAX_PERSISTED_HISTORY_SERIES: usize = 16;
const MAX_PERSISTED_POINTS: usize = 3600;
pub const DEFAULT_INTERVAL_SECS: f64 = 5.0;
pub const DEFAULT_TIMEOUT_SECS: f64 = 10.0;
pub const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CORES: usize = 4096;
const MAX_DEVICES: usize = 256;
const MARKER: &str = "__SSHBOSS_MONITOR_";
const CUSTOM_BEGIN: &str = "__SSHBOSS_MONITOR_CUSTOM_BEGIN_";
const CUSTOM_END: &str = "__SSHBOSS_MONITOR_CUSTOM_END_";
pub const MAX_CUSTOM_METRICS: usize = sshboss_engine::monitor_settings::MAX_CUSTOM_METRICS;
const MAX_CUSTOM_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CUSTOM_TEXT_CHARS: usize = 4096;

/// Fixed, non-mutating probe. Optional vendor failures do not fail Linux stats.
/// Marker lines let parsers keep empty/error sections separate without trusting
/// a command's exit status (the last optional GPU tool may not be installed).
pub const PROBE_COMMAND: &str = concat!(
    "LC_ALL=C; export LC_ALL; ",
    "printf '\\n__SSHBOSS_MONITOR_STAT\\n'; cat /proc/stat 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_CPU\\n'; lscpu 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_TOPOLOGY\\n'; lscpu -p=CPU,SOCKET,CORE 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_MEMORY\\n'; cat /proc/meminfo 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_DISK\\n'; df -Pk 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_HOST\\n'; hostname 2>/dev/null; hostname -I 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_UPTIME\\n'; cat /proc/uptime /proc/loadavg 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_NETWORK\\n'; cat /proc/net/dev 2>/dev/null; ",
    "printf '\\n__SSHBOSS_MONITOR_NVIDIA\\n'; ",
    "if command -v nvidia-smi >/dev/null 2>&1; then ",
    "nvidia-smi --query-gpu=index,name,memory.total,memory.used,utilization.gpu,power.draw,power.limit,temperature.gpu,temperature.gpu.tlimit,driver_version,pcie.link.gen.current,pcie.link.width.current --format=csv,noheader,nounits 2>/dev/null || ",
    "nvidia-smi --query-gpu=index,name,memory.total,memory.used,utilization.gpu,power.draw,power.limit,temperature.gpu,driver_version,pcie.link.gen.current,pcie.link.width.current --format=csv,noheader,nounits 2>/dev/null; fi; ",
    "printf '\\n__SSHBOSS_MONITOR_CUDA\\n'; if command -v nvidia-smi >/dev/null 2>&1; then nvidia-smi 2>/dev/null; fi; ",
    "printf '\\n__SSHBOSS_MONITOR_AMD_STATIC\\n'; if command -v amd-smi >/dev/null 2>&1; then amd-smi static --json 2>/dev/null; fi; ",
    "printf '\\n__SSHBOSS_MONITOR_AMD_METRIC\\n'; if command -v amd-smi >/dev/null 2>&1; then amd-smi metric --usage --power --temperature --mem-usage --pcie --json 2>/dev/null; ",
    "elif command -v rocm-smi >/dev/null 2>&1; then rocm-smi --showproductname --showmeminfo vram --showuse --showtemp --showpower --showmaxpower --showdriverversion --json 2>/dev/null; fi; ",
    "printf '\\n__SSHBOSS_MONITOR_END\\n'; true\n",
);

pub fn validate_timeout(value: Option<&Value>) -> Result<Duration, String> {
    let seconds = match value {
        None => DEFAULT_TIMEOUT_SECS,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        _ => return Err("Monitor timeout must be a number of seconds.".into()),
    };
    if !seconds.is_finite() || !(0.1..=30.0).contains(&seconds) {
        return Err("Monitor timeout must be between 0.1 and 30 seconds.".into());
    }
    Ok(Duration::from_secs_f64(seconds))
}

pub fn config_key_for_session(site: Option<&str>, host: &str, port: u16) -> String {
    match site.filter(|name| !name.is_empty()) {
        Some(name) => format!("site:{name}"),
        // deliberately omit the login name: monitor host lists stay credential-free
        None => format!("ssh:{host}:{port}"),
    }
}

pub fn load_settings(config_root: &Path, vault: &dyn sshboss_platform::SecretVault) -> Result<MonitorSettingsDocument, String> {
    match sshboss_engine::protected_file::read_store(config_root, "monitor", vault)? {
        None => Ok(MonitorSettingsDocument::default()),
        Some(bytes) => {
            let doc = serde_json::from_slice(&bytes).map_err(|e| format!("Invalid monitor settings: {e}"))?;
            validate_settings(doc)
        }
    }
}

pub fn save_settings(config_root: &Path, vault: &dyn sshboss_platform::SecretVault, doc: MonitorSettingsDocument) -> Result<MonitorSettingsDocument, String> {
    let doc = validate_settings(doc)?;
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&doc).map_err(|e| e.to_string())?);
    sshboss_engine::protected_file::write_store(config_root, "monitor", vault, &bytes)?;
    Ok(doc)
}

pub fn validate_settings(doc: MonitorSettingsDocument) -> Result<MonitorSettingsDocument, String> {
    sshboss_engine::monitor_settings::validate_settings(doc)
}

/// Persisted monitor history, keyed by the same stable host key as the
/// settings (`site:<name>` or `ssh:<host>:<port>`), so it survives
/// restarts and reattaches to the same server.
pub type PersistedMonitorHistory = BTreeMap<String, BTreeMap<String, Vec<MonitorHistoryPoint>>>;

/// Trim persisted history to the persistence window ending at each
/// series' newest point, enforcing the store caps. Non-finite values and
/// zero timestamps never persist.
pub fn trim_persisted_history(history: &mut PersistedMonitorHistory) {
    while history.len() > MAX_PERSISTED_HISTORY_KEYS {
        history.pop_first();
    }
    for series_map in history.values_mut() {
        while series_map.len() > MAX_PERSISTED_HISTORY_SERIES {
            series_map.pop_first();
        }
        for points in series_map.values_mut() {
            points.retain(|p| p.t > 0 && p.v.is_finite());
            if let Some(newest) = points.last().map(|p| p.t) {
                let cutoff = newest.saturating_sub(PERSISTED_HISTORY_WINDOW_MS);
                let mut drop = 0;
                while drop < points.len() && points[drop].t < cutoff {
                    drop += 1;
                }
                if drop > 0 {
                    points.drain(0..drop);
                }
            }
            if points.len() > MAX_PERSISTED_POINTS {
                let excess = points.len() - MAX_PERSISTED_POINTS;
                points.drain(0..excess);
            }
        }
        series_map.retain(|_, points| !points.is_empty());
    }
    history.retain(|_, series_map| !series_map.is_empty());
}

pub fn load_persisted_history(
    config_root: &Path,
    vault: &dyn sshboss_platform::SecretVault,
) -> Result<PersistedMonitorHistory, String> {
    match sshboss_engine::protected_file::read_store(config_root, "monitor-history", vault)? {
        None => Ok(BTreeMap::new()),
        Some(bytes) => {
            let mut history: PersistedMonitorHistory =
                serde_json::from_slice(&bytes).map_err(|e| format!("Invalid monitor history: {e}"))?;
            trim_persisted_history(&mut history);
            Ok(history)
        }
    }
}

pub fn save_persisted_history(
    config_root: &Path,
    vault: &dyn sshboss_platform::SecretVault,
    history: &PersistedMonitorHistory,
) -> Result<(), String> {
    let mut trimmed = history.clone();
    trim_persisted_history(&mut trimmed);
    let bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(&trimmed).map_err(|e| format!("Cannot encode monitor history: {e}"))?,
    );
    sshboss_engine::protected_file::write_store(config_root, "monitor-history", vault, &bytes)
}

pub fn build_probe_command(customs: &[MonitorCustomMetric], nonce: &str) -> String {
    let mut script = String::from(PROBE_COMMAND);
    for (idx, metric) in customs.iter().take(MAX_CUSTOM_METRICS).enumerate() {
        // Quote the command as one shell argument so its syntax cannot escape
        // the wrapper and alter later metric blocks. This is not a sandbox.
        let command = metric.command.replace('\r', "").replace('\'', "'\\''");
        script.push_str(&format!(
            "\nprintf '\\n%s\\n' '{CUSTOM_BEGIN}{nonce}_{idx}'\ncommand sh -c '{command}' 2>/dev/null | command dd bs=1024 count={} 2>/dev/null\nprintf '\\n%s\\n' '{CUSTOM_END}{nonce}_{idx}'\n",
            MAX_CUSTOM_OUTPUT_BYTES / 1024,
        ));
    }
    script
}

/// Execute one explicitly approved draft on an existing SSH connection without
/// saving it, running other custom commands, or changing monitor history.
pub async fn test_custom_metric(
    ssh: &SshConnection, metric: MonitorCustomMetric, timeout: Duration,
) -> Result<MonitorCustomReading, String> {
    let mut doc = MonitorSettingsDocument::default();
    let mut host = sshboss_types::MonitorHostConfig::default();
    host.custom_metrics.push(metric);
    doc.hosts.insert("test".into(), host);
    let mut validated = validate_settings(doc)?;
    let metric = validated.hosts.remove("test").ok_or("Missing custom metric")?.custom_metrics.remove(0);
    let customs = [metric];
    let nonce = sshboss_crypto::random::unique_hex(16);
    let output = ssh.exec_command_bounded(&build_probe_command(&customs, &nonce), timeout, MAX_OUTPUT_BYTES)
        .await.map_err(|error| format!("Custom metric test failed: {error}"))?;
    if output.exit_code != Some(0) { return Err("The custom metric test probe failed.".into()); }
    let text = String::from_utf8_lossy(&output.stdout);
    let (_, blocks) = split_custom_sections(&text, &nonce, &customs);
    parse_custom_metrics(&customs, &blocks).into_iter().next().ok_or_else(|| "No custom metric result.".into())
}

#[derive(Default)]
struct MonitorRegistry {
    hosts: BTreeMap<u64, Arc<tokio::sync::Mutex<MonitorState>>>,
    last_beep_ms: Option<u64>,
}

#[derive(Default)]
struct MonitorState {
    connection: Option<Weak<SshConnection>>,
    counters: BTreeMap<u32, CpuTicks>,
    aggregate: Option<CpuTicks>,
    network: Option<NetworkCounters>,
    network_interfaces: BTreeMap<String, NetworkCounters>,
    last_sample_ms: Option<u64>,
    consecutive_failures: u32,
    outage_since_ms: Option<u64>,
    last_good_snapshot: Option<MonitorSnapshot>,
    last_good_sampled_at: Option<u64>,
    history: BTreeMap<String, Vec<MonitorHistoryPoint>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct NetworkCounters { rx: u64, tx: u64 }

pub struct MonitorRequest<'a> {
    pub tab: u64,
    pub key: &'a str,
    pub name: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub protocol: &'a str,
    pub ssh: Option<Arc<SshConnection>>,
    pub connected: bool,
    pub timeout: Duration,
    pub custom_metrics: &'a [MonitorCustomMetric],
    pub outage_threshold: u32,
}

/// Per-tab state is held across await, but the registry lock is never held
/// across await. A reconnect resets counters; a closed tab is pruned explicitly.
#[derive(Clone, Default)]
pub struct Monitors {
    inner: Arc<Mutex<MonitorRegistry>>,
}

impl Monitors {
    pub fn forget(&self, tab: u64) {
        self.inner.lock().expect("monitor registry").hosts.remove(&tab);
    }

    pub fn retain(&self, live: &BTreeSet<u64>) {
        self.inner.lock().expect("monitor registry").hosts.retain(|id, _| live.contains(id));
    }

    /// Seed a tab's history from the persisted store (recovered across a
    /// restart) when this process has no history for the tab yet. Points
    /// older than the retention window are dropped; a tab that already
    /// sampled keeps its live history untouched.
    pub fn seed_history(&self, tab: u64, series: BTreeMap<String, Vec<MonitorHistoryPoint>>) {
        if series.is_empty() {
            return;
        }
        let mut reg = self.inner.lock().expect("monitor registry");
        let state = reg.hosts.entry(tab).or_default();
        // Hold the per-tab lock only for this synchronous check-and-set;
        // sampling takes the same lock around its await-free sections.
        let Ok(mut state) = state.try_lock() else { return };
        if !state.history.is_empty() || state.last_good_snapshot.is_some() {
            return;
        }
        let now = state
            .history
            .values()
            .flatten()
            .map(|p| p.t)
            .max()
            .unwrap_or(0)
            .max(series.values().flatten().map(|p| p.t).max().unwrap_or(0));
        for (key, mut points) in series {
            points.retain(|p| p.v.is_finite() && p.t > 0);
            trim_history_series(&mut points, now);
            if points.len() > MAX_HISTORY_POINTS {
                let excess = points.len() - MAX_HISTORY_POINTS;
                points.drain(0..excess);
            }
            if !points.is_empty() {
                state.history.insert(key, points);
            }
        }
    }

    pub fn evaluate_alerts(
        &self,
        samples: &mut [MonitorSample],
        settings: &MonitorSettings,
        at_ms: u64,
    ) {
        let mut reg = self.inner.lock().expect("monitor registry");
        let cooldown_ms = u64::from(settings.beep_cooldown_secs).saturating_mul(1000);
        for sample in samples {
            if sample.outage_started {
                if settings.notify_on_outage {
                    sample.notice_tone = Some("warn".to_string());
                }
                if settings.beep_on_outage
                    && reg
                        .last_beep_ms
                        .is_none_or(|prev| at_ms.saturating_sub(prev) >= cooldown_ms)
                {
                    reg.last_beep_ms = Some(at_ms);
                    sample.should_beep = true;
                }
            } else if sample.recovered && settings.notify_on_outage {
                sample.notice_tone = Some("success".to_string());
            }
        }
    }

    pub async fn sample(&self, request: MonitorRequest<'_>) -> MonitorSample {
        let start = Instant::now();
        let sampled_at = unix_now_ms();
        let mut sample = MonitorSample {
            tab: request.tab,
            key: request.key.to_string(),
            name: request.name.to_string(),
            host: request.host.to_string(),
            port: request.port,
            protocol: request.protocol.to_string(),
            status: "ok".into(),
            sampled_at,
            ..Default::default()
        };
        let state = self.inner.lock().expect("monitor registry").hosts.entry(request.tab).or_default().clone();
        let Ok(mut state) = state.try_lock() else {
            sample.status = "busy".into();
            sample.error = "A monitor sample is already running for this server.".into();
            return sample;
        };
        let Some(ssh) = request.ssh else {
            sample.status = if request.connected { "unsupported" } else { "disconnected" }.into();
            sample.error = if request.connected {
                "Monitoring needs an SSH, SFTP or SCP session.".into()
            } else {
                "This server is disconnected. Reconnect its session before monitoring.".into()
            };
            if !request.connected { record_failure(&mut state, &mut sample, request.outage_threshold, sampled_at); }
            populate_sample_history_and_stale(&state, &mut sample);
            sample.sampled_at = unix_now_ms();
            return sample;
        };
        if !state.connection.as_ref().and_then(Weak::upgrade).is_some_and(|old| Arc::ptr_eq(&old, &ssh)) {
            reset_rates(&mut state);
            state.connection = Some(Arc::downgrade(&ssh));
        }
        let nonce = sshboss_crypto::random::unique_hex(16);
        let command = build_probe_command(request.custom_metrics, &nonce);
        match ssh.exec_command_bounded(&command, request.timeout, MAX_OUTPUT_BYTES).await {
            Ok(output) if output.exit_code == Some(0) => {
                match parse_snapshot_with_customs(&String::from_utf8_lossy(&output.stdout), &mut state, request.custom_metrics, &nonce, sampled_at) {
                    Ok(snapshot) => {
                        record_snapshot_history(&mut state, &snapshot, sampled_at);
                        sample.snapshot = Some(snapshot);
                        record_recovery(&mut state, &mut sample, request.outage_threshold);
                    }
                    Err(error) => {
                        reset_rates(&mut state);
                        record_failure(&mut state, &mut sample, request.outage_threshold, sampled_at);
                        sample.status = "error".into(); sample.error = error;
                    }
                }
            }
            Ok(output) => {
                reset_rates(&mut state);
                record_failure(&mut state, &mut sample, request.outage_threshold, sampled_at);
                sample.status = "error".into();
                sample.error = format!("The Linux monitoring probe failed (exit {:?}).", output.exit_code);
            }
            Err(error) => {
                reset_rates(&mut state);
                record_failure(&mut state, &mut sample, request.outage_threshold, sampled_at);
                sample.status = "error".into();
                sample.error = error.to_string();
            }
        }
        populate_sample_history_and_stale(&state, &mut sample);
        sample.latency_ms = start.elapsed().as_millis() as u64;
        sample
    }
}

fn push_history_point(
    history: &mut BTreeMap<String, Vec<MonitorHistoryPoint>>,
    key: &str,
    value: Option<f64>,
    sampled_at: u64,
) {
    let Some(v) = value.filter(|n| n.is_finite()) else {
        return;
    };
    let series = history.entry(key.to_string()).or_default();
    series.push(MonitorHistoryPoint { t: sampled_at, v });
    trim_history_series(series, sampled_at);
}

/// Drop points older than the retention window ending at `now_ms`, and
/// cap the count, keeping the newest points.
fn trim_history_series(series: &mut Vec<MonitorHistoryPoint>, now_ms: u64) {
    let cutoff = now_ms.saturating_sub(HISTORY_WINDOW_MS);
    let mut drop = 0;
    while drop < series.len() && series[drop].t < cutoff {
        drop += 1;
    }
    if drop > 0 {
        series.drain(0..drop);
    }
    if series.len() > MAX_HISTORY_POINTS {
        let excess = series.len() - MAX_HISTORY_POINTS;
        series.drain(0..excess);
    }
}

fn record_snapshot_history(state: &mut MonitorState, snapshot: &MonitorSnapshot, sampled_at: u64) {
    state.last_good_snapshot = Some(snapshot.clone());
    state.last_good_sampled_at = Some(sampled_at);
    push_history_point(&mut state.history, "cpu", snapshot.cpu.percent, sampled_at);
    push_history_point(
        &mut state.history,
        "mem",
        snapshot.memory.as_ref().map(|m| m.percent),
        sampled_at,
    );
    push_history_point(
        &mut state.history,
        "swap",
        snapshot.swap.as_ref().map(|s| s.percent),
        sampled_at,
    );
    push_history_point(&mut state.history, "disk", snapshot.disk_max_percent, sampled_at);
    push_history_point(
        &mut state.history,
        "load",
        snapshot.load_average.first().copied(),
        sampled_at,
    );
    push_history_point(
        &mut state.history,
        "net_in",
        snapshot.network.as_ref().and_then(|n| n.rx_bytes_per_sec),
        sampled_at,
    );
    push_history_point(
        &mut state.history,
        "net_out",
        snapshot.network.as_ref().and_then(|n| n.tx_bytes_per_sec),
        sampled_at,
    );
    push_history_point(&mut state.history, "gpu", snapshot.gpu_mean_percent, sampled_at);

    let active_custom: BTreeSet<String> = snapshot
        .custom
        .iter()
        .map(|item| format!("custom:{}", item.id))
        .collect();
    state
        .history
        .retain(|key, _| !key.starts_with("custom:") || active_custom.contains(key));
    for item in &snapshot.custom {
        push_history_point(&mut state.history, &format!("custom:{}", item.id), item.value, sampled_at);
    }
}

fn populate_sample_history_and_stale(state: &MonitorState, sample: &mut MonitorSample) {
    sample.last_good_sampled_at = state.last_good_sampled_at;
    if sample.snapshot.is_none() {
        sample.stale_snapshot = state.last_good_snapshot.clone();
    }
    sample.history = state.history.clone();
    let mut sparklines = BTreeMap::new();
    for (key, series) in &state.history {
        let (min, max) = match key.as_str() {
            "cpu" | "mem" | "swap" | "disk" | "gpu" => (Some(0.0), Some(100.0)),
            _ => (None, None),
        };
        if let Some(points) = compute_sparkline_points(series, min, max) {
            sparklines.insert(key.clone(), points);
        }
    }
    sample.sparklines = sparklines;
}

fn reset_rates(state: &mut MonitorState) {
    state.counters.clear();
    state.aggregate = None;
    state.network = None;
    state.network_interfaces.clear();
    state.last_sample_ms = None;
}

fn record_failure(state: &mut MonitorState, sample: &mut MonitorSample, threshold: u32, at_ms: u64) {
    let previous = state.consecutive_failures;
    let threshold = threshold.max(1);
    state.consecutive_failures = previous.saturating_add(1);
    let since = *state.outage_since_ms.get_or_insert(at_ms);
    sample.consecutive_failures = state.consecutive_failures;
    sample.outage_since_ms = Some(since);
    sample.outage_duration_text = Some(format_duration_ms(at_ms.saturating_sub(since)));
    sample.outage = state.consecutive_failures >= threshold;
    sample.outage_started = previous < threshold && state.consecutive_failures >= threshold;
}

fn record_recovery(state: &mut MonitorState, sample: &mut MonitorSample, threshold: u32) {
    sample.recovered = state.outage_since_ms.is_some() && state.consecutive_failures >= threshold.max(1);
    state.consecutive_failures = 0;
    state.outage_since_ms = None;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CpuTicks { total: u64, idle: u64 }

fn cpu_ticks(fields: &[&str]) -> Option<CpuTicks> {
    // guest/guest_nice are already included in user/nice on Linux.
    let values = fields.get(1..9)?.iter().map(|v| v.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    let total = values.iter().try_fold(0u64, |a, b| a.checked_add(*b))?;
    Some(CpuTicks { total, idle: values[3].checked_add(values[4])? })
}

fn delta_percent(old: Option<CpuTicks>, new: CpuTicks) -> Option<f64> {
    let old = old?;
    let total = new.total.checked_sub(old.total)?;
    let idle = new.idle.checked_sub(old.idle)?;
    if total == 0 || idle > total { return None; }
    Some(((total - idle) as f64 * 100.0 / total as f64).clamp(0.0, 100.0))
}

fn sections(output: &str) -> BTreeMap<String, String> {
    let mut result = BTreeMap::<String, String>::new();
    let mut current = String::new();
    for line in output.lines() {
        if let Some(name) = line.trim().strip_prefix(MARKER) {
            current = name.to_string();
            result.entry(current.clone()).or_default();
        } else if !current.is_empty() {
            let text = result.entry(current.clone()).or_default();
            // Bound each parsed section even within the overall exec limit.
            if text.len() < MAX_OUTPUT_BYTES { text.push_str(line); text.push('\n'); }
        }
    }
    result
}

fn split_custom_sections<'a>(output: &'a str, nonce: &str, customs: &[MonitorCustomMetric]) -> (&'a str, BTreeMap<usize, String>) {
    let begin_prefix = format!("{CUSTOM_BEGIN}{nonce}_");
    let end_prefix = format!("{CUSTOM_END}{nonce}_");
    let base_end = output.find(&begin_prefix).unwrap_or(output.len());
    let base = &output[..base_end];
    let mut blocks = BTreeMap::new();
    let mut next = 0usize;
    let mut open: Option<usize> = None;
    let mut current = String::new();
    for line in output[base_end..].lines() {
        let trimmed = line.trim();
        if open.is_none() {
            if let Some(rest) = trimmed.strip_prefix(&begin_prefix) {
                if next < customs.len() && rest.parse::<usize>().ok() == Some(next) {
                    open = Some(next); current.clear(); continue;
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix(&end_prefix) {
            if open.is_some_and(|idx| rest.parse::<usize>().ok() == Some(idx)) {
                blocks.insert(open.expect("open block"), current.trim().to_string());
                open = None; next += 1; current.clear(); continue;
            }
        }
        if open.is_some() {
            if !current.is_empty() { current.push('\n'); }
            if current.len() < MAX_CUSTOM_OUTPUT_BYTES { current.push_str(line); }
        }
    }
    (base, blocks)
}

#[cfg(test)]
fn parse_snapshot(output: &str, state: &mut MonitorState) -> Result<MonitorSnapshot, String> {
    parse_snapshot_with_customs(output, state, &[], "", unix_now_ms())
}

fn parse_snapshot_with_customs(output: &str, state: &mut MonitorState, customs: &[MonitorCustomMetric], nonce: &str, sampled_at: u64) -> Result<MonitorSnapshot, String> {
    let (builtin_output, custom_blocks) = split_custom_sections(output, nonce, customs);
    let sections = sections(builtin_output);
    let get = |key: &str| sections.get(key).map(String::as_str).unwrap_or("");
    if !get("END").trim().is_empty() || !sections.contains_key("END") {
        return Err("The monitoring probe returned incomplete output.".into());
    }
    let mut snapshot = MonitorSnapshot::default();
    let mut counters = BTreeMap::new();
    let mut aggregate = None;
    for line in get("STAT").lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let Some(ticks) = cpu_ticks(&fields) else { continue };
        if fields.first() == Some(&"cpu") { aggregate = Some(ticks); }
        else if let Some(id) = fields.first().and_then(|s| s.strip_prefix("cpu")).and_then(|s| s.parse::<u32>().ok()) {
            if counters.len() < MAX_CORES { counters.insert(id, ticks); }
        }
    }
    if counters.is_empty() {
        return Err("Linux /proc/stat CPU counters are unavailable or invalid.".into());
    }
    snapshot.cpu = parse_cpu(get("CPU"), get("TOPOLOGY"), &counters, &state.counters, aggregate, state.aggregate);
    state.counters = counters;
    state.aggregate = aggregate;
    snapshot.memory = parse_memory(get("MEMORY"));
    snapshot.swap = parse_swap(get("MEMORY"));
    snapshot.network = parse_network(get("NETWORK"), state, sampled_at);
    state.last_sample_ms = Some(sampled_at);
    snapshot.disks = parse_disks(get("DISK"));
    let mut host_lines = get("HOST").lines().map(str::trim).filter(|s| !s.is_empty());
    snapshot.hostname = host_lines.next().unwrap_or("").chars().take(253).collect();
    snapshot.primary_ip = host_lines.next().and_then(|s| s.split_whitespace().next()).unwrap_or("").chars().take(45).collect();
    let uptime = get("UPTIME").lines().filter_map(|line| line.split_whitespace().next()).collect::<Vec<_>>();
    snapshot.uptime_seconds = uptime.first().and_then(|s| s.parse::<f64>().ok()).filter(|n| n.is_finite() && *n >= 0.0);
    snapshot.load_average = get("UPTIME").lines().nth(1).into_iter().flat_map(|s| s.split_whitespace().take(3)).filter_map(|s| s.parse::<f64>().ok()).filter(|n| n.is_finite() && *n >= 0.0).collect();
    snapshot.gpus = parse_nvidia(get("NVIDIA"));
    snapshot.cuda_version = parse_cuda(get("CUDA"));
    let amd = parse_amd(get("AMD_STATIC"), get("AMD_METRIC"));
    if snapshot.gpus.is_empty() { snapshot.gpus = amd; }
    else { snapshot.gpus.extend(amd); }
    snapshot.custom = parse_custom_metrics(customs, &custom_blocks);
    populate_snapshot_derived_metrics(&mut snapshot);
    if snapshot.memory.is_none() { snapshot.warnings.push("RAM telemetry is unavailable.".into()); }
    if snapshot.disks.is_empty() { snapshot.warnings.push("Disk telemetry is unavailable.".into()); }
    if snapshot.gpus.is_empty() { snapshot.warnings.push("No GPU telemetry: install/vendor-enable nvidia-smi, amd-smi or rocm-smi, or this server has no supported GPU.".into()); }
    Ok(snapshot)
}

fn parse_cpu(info: &str, topology: &str, new: &BTreeMap<u32, CpuTicks>, old: &BTreeMap<u32, CpuTicks>, aggregate: Option<CpuTicks>, old_aggregate: Option<CpuTicks>) -> MonitorCpu {
    let sum = |map: &BTreeMap<u32, CpuTicks>| -> Option<CpuTicks> {
        Some(CpuTicks {
            total: map.values().try_fold(0u64, |n, t| n.checked_add(t.total))?,
            idle: map.values().try_fold(0u64, |n, t| n.checked_add(t.idle))?,
        })
    };
    let (new_total, old_total) = if aggregate.is_some() { (aggregate, old_aggregate) } else { (sum(new), sum(old)) };
    let mut cpu = MonitorCpu {
        logical_count: new.len() as u32,
        percent: new_total.and_then(|new| delta_percent(old_total, new)),
        ..Default::default()
    };
    for line in info.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim() == "Model name" { cpu.model = value.trim().chars().take(256).collect(); }
        }
    }
    let mut mapping = BTreeMap::new();
    for line in topology.lines().filter(|l| !l.starts_with('#')) {
        let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        if let (Some(Ok(id)), Some(Ok(socket)), Some(Ok(core))) = (fields.first().map(|s| s.parse::<u32>()), fields.get(1).map(|s| s.parse::<u32>()), fields.get(2).map(|s| s.parse::<u32>())) {
            mapping.insert(id, (Some(socket), core));
        }
    }
    let mut groups = BTreeMap::<(Option<u32>, u32), Vec<MonitorCpuThread>>::new();
    for (id, ticks) in new {
        let (socket, core) = mapping.get(id).copied().unwrap_or((None, *id));
        groups.entry((socket, core)).or_default().push(MonitorCpuThread { id: *id, percent: delta_percent(old.get(id).copied(), *ticks) });
    }
    cpu.cores = groups.into_iter().map(|((socket, core), threads)| MonitorCpuCore { socket, core, threads }).collect();
    cpu
}

fn parse_memory(text: &str) -> Option<MonitorMemory> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() >= 2 && fields.get(2).unwrap_or(&"kB") == &"kB" {
            if let Ok(n) = fields[1].parse::<u64>() { values.insert(fields[0].trim_end_matches(':'), n.checked_mul(1024)?); }
        }
    }
    let total = *values.get("MemTotal")?;
    if total == 0 { return None; }
    let available = values.get("MemAvailable").copied().unwrap_or_else(|| values.get("MemFree").copied().unwrap_or(0).saturating_add(values.get("Buffers").copied().unwrap_or(0)).saturating_add(values.get("Cached").copied().unwrap_or(0))).min(total);
    let used = total.saturating_sub(available);
    Some(MonitorMemory { total_bytes: total, used_bytes: used, available_bytes: available, percent: used as f64 * 100.0 / total as f64 })
}

fn parse_swap(text: &str) -> Option<MonitorSwap> {
    let mut total = None;
    let mut free = None;
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() >= 2 && fields.get(2).unwrap_or(&"kB") == &"kB" {
            let Ok(kib) = fields[1].parse::<u64>() else { continue };
            let Some(bytes) = kib.checked_mul(1024) else { continue };
            match fields[0].trim_end_matches(':') {
                "SwapTotal" => total = Some(bytes),
                "SwapFree" => free = Some(bytes),
                _ => {}
            }
        }
    }
    let total = total?;
    let free = free.unwrap_or(0).min(total);
    let used = total.saturating_sub(free);
    Some(MonitorSwap { total_bytes: total, used_bytes: used, free_bytes: free,
        percent: if total == 0 { 0.0 } else { used as f64 * 100.0 / total as f64 } })
}

fn parse_network(text: &str, state: &mut MonitorState, sampled_at: u64) -> Option<MonitorNetwork> {
    let mut counters = NetworkCounters::default();
    let mut saw_interface = false;
    let mut interfaces = BTreeMap::new();
    for line in text.lines() {
        let Some((iface, rest)) = line.split_once(':') else { continue };
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" { continue; }
        let fields = rest.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 { continue; }
        let (Ok(rx), Ok(tx)) = (fields[0].parse::<u64>(), fields[8].parse::<u64>()) else { continue };
        counters.rx = counters.rx.saturating_add(rx);
        counters.tx = counters.tx.saturating_add(tx);
        if interfaces.len() < MAX_DEVICES && iface.len() <= 256 {
            interfaces.insert(iface.to_string(), NetworkCounters { rx, tx });
        }
        saw_interface = true;
    }
    if !saw_interface { state.network = None; state.network_interfaces.clear(); return None; }
    let elapsed = state.last_sample_ms.and_then(|old| sampled_at.checked_sub(old)).filter(|ms| *ms > 0);
    let previous = state.network;
    let rate = |old: u64, new: u64| -> Option<f64> {
        let ms = elapsed?;
        if new < old { return None; }
        Some((new - old) as f64 * 1000.0 / ms as f64)
    };
    let rx_bps = previous.and_then(|old| rate(old.rx, counters.rx));
    let tx_bps = previous.and_then(|old| rate(old.tx, counters.tx));
    let interface_readings = interfaces.iter().map(|(name, current)| {
        let previous = state.network_interfaces.get(name);
        let rx = previous.and_then(|old| rate(old.rx, current.rx));
        let tx = previous.and_then(|old| rate(old.tx, current.tx));
        MonitorNetworkInterface {
            name: name.clone(), rx_bytes_total: current.rx, tx_bytes_total: current.tx,
            rx_bytes_per_sec: rx, tx_bytes_per_sec: tx,
            rx_rate_text: format_bits_per_sec(rx), tx_rate_text: format_bits_per_sec(tx),
        }
    }).collect();
    let network = MonitorNetwork {
        rx_bytes_total: counters.rx, tx_bytes_total: counters.tx,
        rx_bytes_per_sec: rx_bps,
        tx_bytes_per_sec: tx_bps,
        rx_rate_text: format_bits_per_sec(rx_bps),
        tx_rate_text: format_bits_per_sec(tx_bps),
        interfaces: interface_readings,
    };
    state.network = Some(counters);
    state.network_interfaces = interfaces;
    Some(network)
}

fn extract_number(text: &str) -> Option<f64> {
    let mut token = String::new();
    let mut started = false;
    for c in text.chars() {
        if !started {
            if c == '-' || c == '+' || c.is_ascii_digit() { started = true; token.push(c); }
        } else if c.is_ascii_digit() || c == '.' {
            token.push(c);
        } else { break; }
    }
    token.parse::<f64>().ok().filter(|n| n.is_finite())
}

fn parse_custom_metrics(customs: &[MonitorCustomMetric], blocks: &BTreeMap<usize, String>) -> Vec<MonitorCustomReading> {
    customs.iter().enumerate().map(|(idx, metric)| {
        let mut reading = MonitorCustomReading {
            id: metric.id.clone(), name: metric.name.clone(), parse: metric.parse,
            display: metric.display, unit: metric.unit.clone(), value: None,
            text: String::new(), display_text: String::new(), error: String::new(),
        };
        let Some(raw) = blocks.get(&idx) else {
            reading.error = "The custom command returned no complete output block.".into();
            reading.display_text = format_custom_reading(&reading);
            return reading;
        };
        let raw = raw.trim();
        match metric.parse {
            MonitorMetricParse::Number => match extract_number(raw) {
                Some(value) => reading.value = Some(value),
                None => reading.error = "No finite numeric token in custom command output.".into(),
            },
            MonitorMetricParse::Regex => {
                let pattern = metric.regex.as_deref().unwrap_or("");
                match regex::Regex::new(pattern) {
                    Ok(re) => match re.captures(raw).and_then(|caps| caps.get(1).or_else(|| caps.get(0))) {
                        Some(capture) => match capture.as_str().trim().parse::<f64>().ok().filter(|n| n.is_finite()) {
                            Some(value) => reading.value = Some(value),
                            None => reading.error = "The regex capture is not a finite number.".into(),
                        },
                        None => reading.error = "The custom metric regex did not match.".into(),
                    },
                    Err(error) => reading.error = format!("Invalid custom metric regex: {error}"),
                }
            }
            MonitorMetricParse::Text => {
                reading.text = raw.chars().take(MAX_CUSTOM_TEXT_CHARS).collect();
                if raw.chars().count() > MAX_CUSTOM_TEXT_CHARS { reading.error = "Custom text output was truncated for display.".into(); }
            }
        }
        reading.display_text = format_custom_reading(&reading);
        reading
    }).collect()
}

fn df_unescape(text: &str) -> String {
    text.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

fn parse_disks(text: &str) -> Vec<MonitorDisk> {
    let mut disks = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with("Filesystem") { continue; }
        let mut fields = line.split_whitespace().collect::<Vec<_>>();
        // POSIX df -P may wrap a long device name onto its own line.
        if fields.len() == 1 {
            if let Some(next) = lines.next() { fields.extend(next.split_whitespace()); }
        }
        if fields.len() < 6 { continue; }
        let device = df_unescape(fields[0]);
        // Pseudo filesystems are not disk capacity. Keep real /dev devices,
        // ZFS/btrfs pool names and network mounts; do not filter by '/dev/' only.
        if matches!(device.as_str(), "tmpfs" | "devtmpfs" | "udev" | "none" | "proc" | "sysfs" | "cgroup" | "cgroup2" | "overlay" | "squashfs" | "efivarfs" | "securityfs" | "debugfs" | "tracefs") || device.starts_with("/dev/loop") { continue; }
        let Ok(total_kib) = fields[1].parse::<u64>() else { continue };
        let Ok(used_kib) = fields[2].parse::<u64>() else { continue };
        let Ok(available_kib) = fields[3].parse::<u64>() else { continue };
        // A line this parser cannot read is dropped rather than shown as a
        // filesystem with no capacity or no use: the host's `df` is text, and a
        // wrong number in a disk list is worse than a row the list does not
        // have. This expression is the only place that decides, so the decision
        // is written down here rather than left to its shape.
        let percent = fields[4].trim_end_matches('%').parse::<f64>().ok();
        let (Some(total), Some(used), Some(available), Some(percent)) = (total_kib.checked_mul(1024), used_kib.checked_mul(1024), available_kib.checked_mul(1024), percent) else { continue };
        if total == 0 || !percent.is_finite() { continue; }
        disks.push(MonitorDisk { device, mount: df_unescape(&fields[5..].join(" ")), total_bytes: total, used_bytes: used, available_bytes: available, percent: percent.clamp(0.0, 100.0) });
        if disks.len() >= MAX_DEVICES { break; }
    }
    disks
}

fn number(value: &str) -> Option<f64> {
    let value = value.trim();
    if value.is_empty() || value.starts_with('[') || matches!(value.to_ascii_lowercase().as_str(), "n/a" | "[n/a]" | "not supported" | "unknown" | "nan") { return None; }
    value.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0)
}
fn percent(value: &str) -> Option<f64> { number(value).map(|n| n.clamp(0.0, 100.0)) }
fn mib(value: &str) -> Option<u64> { number(value).map(|n| (n * 1024.0 * 1024.0) as u64) }
fn uint(value: &str) -> Option<u32> { number(value).map(|n| n as u32) }
fn json_number(value: Option<&Value>) -> Option<f64> {
    match value? { Value::Number(n) => n.as_f64(), Value::String(s) => number(s), Value::Object(_) => json_number(value?.get("value")), _ => None }.filter(|n| n.is_finite() && *n >= 0.0)
}
fn json_percent(value: Option<&Value>) -> Option<f64> { json_number(value).map(|n| n.clamp(0.0, 100.0)) }
fn json_memory(value: Option<&Value>) -> Option<u64> {
    let n = json_number(value)?;
    let unit = value.and_then(|v| v.get("unit")).and_then(Value::as_str).unwrap_or("MB");
    let scale = match unit.to_ascii_uppercase().as_str() { "B" => 1.0, "KB" => 1000.0, "KIB" => 1024.0, "GB" => 1e9, "GIB" => 1024.0 * 1024.0 * 1024.0, "TB" => 1e12, "TIB" => 1024.0_f64.powi(4), _ => 1024.0 * 1024.0 };
    Some((n * scale) as u64)
}
fn json_text(value: Option<&Value>) -> String { value.and_then(Value::as_str).unwrap_or("").chars().take(256).collect() }

/// Two-level lookup (`root[a][b]`). A free function, not a closure: a closure's
/// return type is tied to one inferred lifetime, so it cannot hand back a
/// reference borrowed from `root` while `a` and `b` are borrowed separately.
fn json_field<'a>(root: Option<&'a Value>, a: &str, b: &str) -> Option<&'a Value> {
    root?.get(a)?.get(b)
}

fn parse_nvidia(text: &str) -> Vec<MonitorGpu> {
    let mut gpus = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
        // New drivers include tlimit; older drivers omit that one field.
        if fields.len() != 11 && fields.len() != 12 { continue; }
        let extended = fields.len() == 12;
        let Some(index) = uint(fields[0]) else { continue };
        gpus.push(enrich_gpu(MonitorGpu {
            index, vendor: "NVIDIA".into(), name: fields[1].chars().take(256).collect(),
            percent: percent(fields[4]), memory_used_bytes: mib(fields[3]), memory_total_bytes: mib(fields[2]),
            vram_percent: None,
            power_watts: number(fields[5]), power_limit_watts: number(fields[6]),
            temperature_c: number(fields[7]), temperature_limit_c: extended.then(|| number(fields[8])).flatten(),
            thermal_fill_percent: None,
            temperature_sensor: "GPU".into(), driver: fields[if extended { 9 } else { 8 }].to_string(),
            pcie_generation: uint(fields[if extended { 10 } else { 9 }]), pcie_width: uint(fields[if extended { 11 } else { 10 }]),
            pcie_quality_percent: None,
        }));
        if gpus.len() >= MAX_DEVICES { break; }
    }
    gpus
}

fn parse_cuda(text: &str) -> String {
    text.lines().find_map(|line| line.split("CUDA Version:").nth(1)).map(|s| s.split_whitespace().next().unwrap_or("").trim_matches('|').chars().take(32).collect()).unwrap_or_default()
}

/// amd-smi has used both a top-level array and {gpu_data: [...]}; some
/// versions key records by GPU number. Match records by ID, never array offset.
fn amd_records(text: &str) -> BTreeMap<u32, Value> {
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else { return BTreeMap::new() };
    let records = value.get("gpu_data").unwrap_or(&value);
    let mut result = BTreeMap::new();
    let mut insert = |record: &Value, fallback: u32| {
        if let Some(id) = record.get("gpu").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).or(Some(fallback)) {
            if result.len() < MAX_DEVICES { result.insert(id, record.clone()); }
        }
    };
    match records {
        Value::Array(items) => for (i, record) in items.iter().enumerate() { insert(record, i as u32); },
        Value::Object(items) => for (i, (key, record)) in items.iter().enumerate() { insert(record, key.parse().unwrap_or(i as u32)); },
        _ => {}
    }
    result
}

fn pcie_generation(speed: Option<f64>) -> Option<u32> {
    match speed? { s if (s - 2.5).abs() < 0.01 => Some(1), s if (s - 5.0).abs() < 0.01 => Some(2), s if (s - 8.0).abs() < 0.01 => Some(3), s if (s - 16.0).abs() < 0.01 => Some(4), s if (s - 32.0).abs() < 0.01 => Some(5), s if (s - 64.0).abs() < 0.01 => Some(6), _ => None }
}

fn parse_amd(static_text: &str, metric_text: &str) -> Vec<MonitorGpu> {
    let statics = amd_records(static_text);
    let metrics = amd_records(metric_text);
    if !statics.is_empty() || !metrics.is_empty() {
        let ids = statics.keys().chain(metrics.keys()).copied().collect::<BTreeSet<_>>();
        return ids.into_iter().map(|id| {
            let stat = statics.get(&id);
            let metric = metrics.get(&id);
            let temp = metric.and_then(|v| v.get("temperature"));
            let hotspot = json_number(temp.and_then(|v| v.get("hotspot")));
            let limit = stat.and_then(|v| v.get("limit"));
            enrich_gpu(MonitorGpu {
                index: id, vendor: "AMD".into(), name: json_text(json_field(stat, "asic", "market_name")),
                percent: json_percent(json_field(metric, "usage", "gfx_activity")),
                memory_used_bytes: json_memory(json_field(metric, "mem_usage", "used_vram")),
                memory_total_bytes: json_memory(json_field(metric, "mem_usage", "total_vram")).or_else(|| json_memory(json_field(stat, "vram", "size"))),
                vram_percent: None,
                power_watts: json_number(json_field(metric, "power", "socket_power")),
                power_limit_watts: json_number(limit.and_then(|v| v.get("ppt0")).and_then(|v| v.get("socket_power_limit"))),
                temperature_c: hotspot.or_else(|| json_number(temp.and_then(|v| v.get("edge")))),
                temperature_limit_c: json_number(limit.and_then(|v| v.get(if hotspot.is_some() { "slowdown_hotspot_temperature" } else { "slowdown_edge_temperature" }))),
                thermal_fill_percent: None,
                temperature_sensor: if hotspot.is_some() { "Hotspot" } else { "Edge" }.into(),
                driver: json_text(json_field(stat, "driver", "version")),
                pcie_generation: pcie_generation(json_number(json_field(metric, "pcie", "speed"))),
                pcie_width: uint(&json_number(json_field(metric, "pcie", "width")).map(|n| n.to_string()).unwrap_or_default()),
                pcie_quality_percent: None,
            })
        }).collect();
    }
    parse_rocm(metric_text)
}

fn parse_rocm(text: &str) -> Vec<MonitorGpu> {
    let Ok(Value::Object(records)) = serde_json::from_str::<Value>(text.trim()) else { return Vec::new() };
    let mut result = Vec::new();
    for (key, record) in records.iter().filter(|(key, _)| key.starts_with("card")).take(MAX_DEVICES) {
        let Some(index) = key.trim_start_matches("card").parse::<u32>().ok() else { continue };
        let field = |prefix: &str| record.as_object().and_then(|obj| obj.iter().find(|(k, _)| k.starts_with(prefix))).and_then(|(_, v)| v.as_str()).and_then(number);
        let hotspot = field("Temperature (Sensor hotspot)");
        let bytes = |prefix: &str| record.as_object().and_then(|obj| obj.iter().find(|(k, _)| k.starts_with(prefix))).and_then(|(_, v)| v.as_str()).and_then(|s| s.parse::<u64>().ok());
        let text_field = |prefix: &str| record.as_object().and_then(|obj| obj.iter().find(|(k, _)| k.starts_with(prefix))).and_then(|(_, v)| v.as_str()).unwrap_or("").chars().take(256).collect();
        result.push(enrich_gpu(MonitorGpu {
            index, vendor: "AMD".into(), name: text_field("Card series"),
            percent: field("GPU use (%)").map(|n| n.clamp(0.0, 100.0)),
            memory_used_bytes: bytes("VRAM Total Used Memory (B)"), memory_total_bytes: bytes("VRAM Total Memory (B)"),
            vram_percent: None,
            power_watts: field("Average Graphics Package Power (W)").or_else(|| field("Current Graphics Package Power (W)")),
            power_limit_watts: field("Max Graphics Package Power (W)"),
            temperature_c: hotspot.or_else(|| field("Temperature (Sensor edge)")), temperature_limit_c: None,
            thermal_fill_percent: None,
            temperature_sensor: if hotspot.is_some() { "Hotspot" } else { "Edge" }.into(),
            driver: text_field("Driver version"), pcie_generation: None, pcie_width: None,
            pcie_quality_percent: None,
        }));
    }
    result.sort_by_key(|gpu| gpu.index);
    result
}

pub fn compute_thermal_fill_percent(temperature: Option<f64>, limit: Option<f64>) -> Option<f64> {
    let temp = temperature.filter(|t| t.is_finite() && *t >= 0.0)?;
    let ceiling = limit.filter(|l| l.is_finite() && *l > 0.0).unwrap_or(100.0);
    let ratio = (temp / ceiling).min(1.0);
    Some(if ratio <= 0.75 {
        ratio / 0.75 * 20.0
    } else {
        20.0 + (ratio - 0.75) / 0.25 * 80.0
    })
}

pub fn compute_pcie_quality_percent(generation: Option<u32>, width: Option<u32>) -> Option<f64> {
    let gen_val = generation.filter(|&g| g > 0)?;
    let width_val = width.filter(|&w| w > 0)?;
    Some((f64::from(gen_val.min(5)) / 5.0 * 60.0 + f64::from(width_val.min(16)) / 16.0 * 40.0).min(100.0))
}

pub fn compute_memory_percent(used: Option<u64>, total: Option<u64>) -> Option<f64> {
    let used_val = used?;
    let total_val = total.filter(|&t| t > 0)?;
    Some(((used_val as f64 / total_val as f64) * 100.0).min(100.0))
}

pub fn format_bits_per_sec(bytes_per_sec: Option<f64>) -> String {
    let Some(bps) = bytes_per_sec.filter(|n| n.is_finite() && *n >= 0.0) else {
        return "N/A".to_string();
    };
    let bits = bps * 8.0;
    if bits >= 1e9 {
        format!("{:.2} Gbps", bits / 1e9)
    } else if bits >= 1e6 {
        format!("{:.2} Mbps", bits / 1e6)
    } else if bits >= 1e3 {
        format!("{:.1} Kbps", bits / 1e3)
    } else {
        format!("{:.0} bps", bits.round())
    }
}

pub fn format_duration_ms(ms: u64) -> String {
    let seconds = ms / 1000;
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

pub fn format_custom_number(value: f64) -> String {
    if !value.is_finite() {
        return "N/A".to_string();
    }
    let abs = value.abs();
    if abs >= 100.0 {
        format!("{value:.0}")
    } else if abs >= 1.0 {
        format!("{value:.2}")
    } else {
        format!("{value:.3}")
    }
}

pub fn format_custom_reading(reading: &MonitorCustomReading) -> String {
    if reading.parse != MonitorMetricParse::Text {
        if let Some(value) = reading.value.filter(|n| n.is_finite()) {
            let num = format_custom_number(value);
            return if reading.unit.is_empty() {
                num
            } else {
                format!("{num} {}", reading.unit)
            };
        }
        return "N/A".to_string();
    }
    if !reading.text.is_empty() {
        reading.text.clone()
    } else {
        "N/A".to_string()
    }
}

pub fn compute_sparkline_points(
    points: &[MonitorHistoryPoint],
    fixed_min: Option<f64>,
    fixed_max: Option<f64>,
) -> Option<String> {
    let finite: Vec<f64> = points.iter().map(|p| p.v).filter(|n| n.is_finite()).collect();
    if finite.len() < 2 {
        return None;
    }
    let low = fixed_min.unwrap_or_else(|| finite.iter().copied().fold(f64::INFINITY, f64::min));
    let raw_high =
        fixed_max.unwrap_or_else(|| finite.iter().copied().fold(f64::NEG_INFINITY, f64::max));
    let high = if raw_high > low { raw_high } else { low + 1.0 };
    let span = (finite.len().saturating_sub(1)).max(1) as f64;
    let mut coords = Vec::with_capacity(finite.len());
    for (idx, value) in finite.iter().enumerate() {
        let x = (idx as f64 / span) * 400.0;
        let y = 47.0 - ((value - low) / (high - low)).clamp(0.0, 1.0) * 46.0;
        coords.push(format!("{x:.1},{y:.1}"));
    }
    Some(coords.join(" "))
}

fn enrich_gpu(mut gpu: MonitorGpu) -> MonitorGpu {
    gpu.vram_percent = compute_memory_percent(gpu.memory_used_bytes, gpu.memory_total_bytes);
    gpu.thermal_fill_percent = compute_thermal_fill_percent(gpu.temperature_c, gpu.temperature_limit_c);
    gpu.pcie_quality_percent = compute_pcie_quality_percent(gpu.pcie_generation, gpu.pcie_width);
    gpu
}

fn populate_snapshot_derived_metrics(snapshot: &mut MonitorSnapshot) {
    snapshot.disk_max_percent = snapshot
        .disks
        .iter()
        .map(|d| d.percent)
        .filter(|n| n.is_finite())
        .reduce(f64::max);

    let mut gpu_sum = 0.0;
    let mut gpu_count = 0usize;
    let mut power_sum = 0.0;
    let mut power_count = 0usize;
    for gpu in &mut snapshot.gpus {
        if gpu.vram_percent.is_none() {
            gpu.vram_percent = compute_memory_percent(gpu.memory_used_bytes, gpu.memory_total_bytes);
        }
        if gpu.thermal_fill_percent.is_none() {
            gpu.thermal_fill_percent = compute_thermal_fill_percent(gpu.temperature_c, gpu.temperature_limit_c);
        }
        if gpu.pcie_quality_percent.is_none() {
            gpu.pcie_quality_percent = compute_pcie_quality_percent(gpu.pcie_generation, gpu.pcie_width);
        }
        if let Some(p) = gpu.percent.filter(|n| n.is_finite()) {
            gpu_sum += p;
            gpu_count += 1;
        }
        if let Some(w) = gpu.power_watts.filter(|n| n.is_finite()) {
            power_sum += w;
            power_count += 1;
        }
    }
    snapshot.gpu_mean_percent = (gpu_count > 0).then(|| gpu_sum / gpu_count as f64);
    snapshot.gpu_total_power_watts = (power_count > 0).then_some(power_sum);
    for item in &mut snapshot.custom {
        if item.display_text.is_empty() {
            item.display_text = format_custom_reading(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*; use sshboss_platform::SecretVault; use sshboss_types::MonitorHostConfig;
    use serde_json::json;

    const STAT: &str = "cpu 100 0 100 800 0 0 0 0\n\ncpu0 50 0 50 400 0 0 0 0\n\ncpu1 50 0 50 400 0 0 0 0\nintr 1\n";
    const STAT2: &str = "cpu 200 0 200 1600 0 0 0 0\n\ncpu0 150 0 50 800 0 0 0 0\n\ncpu1 50 0 150 800 0 0 0 0\n";
    fn probe(stat: &str, nvidia: &str) -> String {
        format!("{MARKER}STAT\n{stat}\n{MARKER}CPU\nModel name: Test CPU\nCPU(s): 2\n{MARKER}TOPOLOGY\n0,0,0\n1,0,0\n{MARKER}MEMORY\nMemTotal: 1024 kB\nMemAvailable: 256 kB\n{MARKER}DISK\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /data\\040disk\ntmpfs 100 0 100 0% /run\n{MARKER}HOST\nworker\n10.0.0.2 192.168.1.2\n{MARKER}UPTIME\n123.4 50.0\n0.25 0.5 1.0 1/20 33\n{MARKER}NVIDIA\n{nvidia}\n{MARKER}END\n")
    }

    #[test]
    fn cpu_deltas_topology_and_reconnect_reset() {
        let mut state = MonitorState::default();
        let first = parse_snapshot(&probe(STAT, ""), &mut state).unwrap();
        assert_eq!(first.cpu.percent, None);
        assert_eq!(first.cpu.cores.len(), 1);
        assert_eq!(first.cpu.cores[0].threads.len(), 2);
        let second = parse_snapshot(&probe(STAT2, ""), &mut state).unwrap();
        assert_eq!(second.cpu.percent, Some(20.0));
        assert_eq!(second.cpu.cores[0].threads[0].percent, Some(20.0));
        assert_eq!(second.cpu.cores[0].threads[1].percent, Some(20.0));
        assert_eq!(second.memory.as_ref().unwrap().used_bytes, 768 * 1024);
        assert_eq!(second.disks[0].mount, "/data disk");
        assert_eq!(second.primary_ip, "10.0.0.2");
        assert!(parse_snapshot(&probe(STAT, ""), &mut MonitorState::default()).unwrap().cpu.percent.is_none());
    }

    #[test]
    fn nvidia_old_and_new_driver_fields_do_not_shift() {
        let old = "0,Test GPU,24576,1024,42,80.5,300,55,550.54,4,16";
        let new = "0,Test GPU,24576,1024,42,80.5,300,55,90,550.54,4,16";
        for text in [old, new] {
            let gpu = &parse_nvidia(text)[0];
            assert_eq!(gpu.driver, "550.54");
            assert_eq!(gpu.pcie_generation, Some(4));
            assert_eq!(gpu.pcie_width, Some(16));
            assert_eq!(gpu.memory_total_bytes, Some(24 * 1024 * 1024 * 1024));
        }
        assert_eq!(parse_nvidia(new)[0].temperature_limit_c, Some(90.0));
        assert_eq!(parse_nvidia(old)[0].temperature_limit_c, None);
        assert_eq!(parse_nvidia("0,X,N/A,10,50,70,300,50,90,driver,1,4")[0].memory_total_bytes, None);
        assert_eq!(parse_cuda("| NVIDIA-SMI 550 Driver Version: 550 CUDA Version: 12.4 |"), "12.4");
    }

    #[test]
    fn amd_records_match_by_id_and_use_real_limits() {
        let stat = r#"{"gpu_data":[{"gpu":1,"asic":{"market_name":"AMD GPU"},"driver":{"version":"6.8"},"limit":{"ppt0":{"socket_power_limit":{"value":250,"unit":"W"}},"slowdown_hotspot_temperature":{"value":95,"unit":"C"}}}]}"#;
        let metric = r#"{"gpu_data":[{"gpu":0,"usage":{"gfx_activity":{"value":20}}},{"gpu":1,"usage":{"gfx_activity":{"value":80}},"mem_usage":{"total_vram":{"value":16384,"unit":"MB"},"used_vram":{"value":1024,"unit":"MB"}},"power":{"socket_power":{"value":120,"unit":"W"}},"temperature":{"hotspot":{"value":70,"unit":"C"}},"pcie":{"width":16,"speed":{"value":16,"unit":"GT/s"}}}]}"#;
        let gpus = parse_amd(stat, metric);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[1].name, "AMD GPU");
        assert_eq!(gpus[1].percent, Some(80.0));
        assert_eq!(gpus[1].power_limit_watts, Some(250.0));
        assert_eq!(gpus[1].temperature_limit_c, Some(95.0));
        assert_eq!(gpus[1].memory_total_bytes, Some(16 * 1024 * 1024 * 1024));
        assert_eq!(gpus[0].power_limit_watts, None);
        assert_eq!(gpus[1].pcie_generation, Some(4));
        assert_eq!(gpus[1].pcie_width, Some(16));
    }

    #[test]
    fn rocm_json_uses_bytes_not_usage_as_capacity() {
        let text = r#"{"card0":{"Card series":"Radeon","GPU use (%)":"25","VRAM Total Memory (B)":"8589934592","VRAM Total Used Memory (B)":"1073741824","Temperature (Sensor edge) (C)":"50","Average Graphics Package Power (W)":"45","Max Graphics Package Power (W)":"200"}}"#;
        let gpu = &parse_rocm(text)[0];
        assert_eq!(gpu.memory_total_bytes, Some(8 * 1024 * 1024 * 1024));
        assert_eq!(gpu.memory_used_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(gpu.power_limit_watts, Some(200.0));
        assert!(parse_rocm("not json").is_empty());
    }

    #[test]
    fn malformed_missing_and_wrapped_output_are_not_success() {
        let mut state = MonitorState::default();
        assert!(parse_snapshot("", &mut state).is_err());
        assert!(parse_snapshot(&probe("garbage\n", ""), &mut state).is_err());
        let wrapped = format!("{MARKER}STAT\n{STAT}\n{MARKER}MEMORY\nMemTotal: 100 kB\nMemAvailable: 50 kB\n{MARKER}DISK\n/dev/mapper/very-long\n100 25 75 25% /srv\n{MARKER}END\n");
        let snapshot = parse_snapshot(&wrapped, &mut state).unwrap();
        assert_eq!(snapshot.disks[0].device, "/dev/mapper/very-long");
        assert!(snapshot.memory.is_some());
        let overflow = "cpu 18446744073709551615 1 0 0 0 0 0 0\n";
        assert!(parse_snapshot(&probe(overflow, ""), &mut state).is_err());
    }

    #[test]
    fn swap_and_network_rates_need_two_samples_and_reset_safely() {
        let mut state = MonitorState::default();
        let base = probe(STAT, "");
        let with_net = |rx: u64, tx: u64| base.replace(
            &format!("{MARKER}MEMORY\nMemTotal: 1024 kB\nMemAvailable: 256 kB\n"),
            &format!("{MARKER}MEMORY\nMemTotal: 1024 kB\nMemAvailable: 256 kB\nSwapTotal: 100 kB\nSwapFree: 25 kB\n{MARKER}NETWORK\nInter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0: {rx} 1 0 0 0 0 0 0 {tx} 1 0 0 0 0 0 0\n"),
        );
        let first = parse_snapshot_with_customs(&with_net(1000, 2000), &mut state, &[], "", 1000).unwrap();
        assert_eq!(first.swap.as_ref().unwrap().percent, 75.0);
        assert_eq!(first.network.as_ref().unwrap().rx_bytes_per_sec, None);
        assert_eq!(first.network.as_ref().unwrap().interfaces.len(), 1);
        assert_eq!(first.network.as_ref().unwrap().interfaces[0].name, "eth0");
        assert_eq!(first.network.as_ref().unwrap().interfaces[0].rx_bytes_per_sec, None);
        let second = parse_snapshot_with_customs(&with_net(3000, 2500), &mut state, &[], "", 2000).unwrap();
        assert_eq!(second.network.as_ref().unwrap().rx_bytes_per_sec, Some(2000.0));
        assert_eq!(second.network.as_ref().unwrap().tx_bytes_per_sec, Some(500.0));
        assert_eq!(second.network.as_ref().unwrap().interfaces[0].rx_bytes_per_sec, Some(2000.0));
        let reset = parse_snapshot_with_customs(&with_net(10, 20), &mut state, &[], "", 3000).unwrap();
        assert_eq!(reset.network.as_ref().unwrap().rx_bytes_per_sec, None);
        assert_eq!(reset.network.as_ref().unwrap().interfaces[0].rx_bytes_per_sec, None);
    }

    #[test]
    fn custom_blocks_are_nonced_and_cannot_spoof_builtin_readings() {
        let customs = vec![
            MonitorCustomMetric { id: "n".into(), name: "Number".into(), command: "printf 42".into(),
                parse: MonitorMetricParse::Number, regex: None, display: MonitorMetricDisplay::Sparkline, unit: "%".into() },
            MonitorCustomMetric { id: "r".into(), name: "Regex".into(), command: "printf 'load: 1.25'".into(),
                parse: MonitorMetricParse::Regex, regex: Some("load: ([0-9.]+)".into()), display: MonitorMetricDisplay::BigNumber, unit: String::new() },
            MonitorCustomMetric { id: "t".into(), name: "Text".into(), command: "printf ok".into(),
                parse: MonitorMetricParse::Text, regex: None, display: MonitorMetricDisplay::Text, unit: String::new() },
        ];
        let nonce = "testnonce";
        let script = build_probe_command(&customs, nonce);
        assert!(script.contains("__SSHBOSS_MONITOR_CUSTOM_BEGIN_testnonce_0"));
        assert!(script.contains("command dd bs=1024 count=64"));
        assert!(!script.contains("sudo"));
        let output = format!("{}\n{CUSTOM_BEGIN}{nonce}_0\n42\n{CUSTOM_END}{nonce}_0\n{CUSTOM_BEGIN}{nonce}_1\nload: 1.25\n{CUSTOM_END}{nonce}_1\n{CUSTOM_BEGIN}{nonce}_2\nok\n{CUSTOM_END}{nonce}_2\n{MARKER}MEMORY\nMemTotal: 1 kB\nMemAvailable: 0 kB\n", probe(STAT, ""));
        let snapshot = parse_snapshot_with_customs(&output, &mut MonitorState::default(), &customs, nonce, 1).unwrap();
        assert_eq!(snapshot.memory.as_ref().unwrap().total_bytes, 1024 * 1024);
        assert_eq!(snapshot.custom[0].value, Some(42.0));
        assert_eq!(snapshot.custom[1].value, Some(1.25));
        assert_eq!(snapshot.custom[2].text, "ok");
        let fake = format!("{}\n{CUSTOM_BEGIN}{nonce}_0\n{MARKER}MEMORY\nMemTotal: 1 kB\nMemAvailable: 0 kB\n{MARKER}END\n", probe(STAT, ""));
        let snapshot = parse_snapshot_with_customs(&fake, &mut MonitorState::default(), &customs, nonce, 1).unwrap();
        assert!(snapshot.custom[0].error.contains("no complete output"));
    }

    #[cfg(unix)]
    #[test]
    fn custom_shell_syntax_cannot_escape_its_wrapper() {
        let metric = |command: &str| MonitorCustomMetric {
            id: "metric".into(), name: "Metric".into(), command: command.into(),
            parse: MonitorMetricParse::Text, regex: None, display: MonitorMetricDisplay::Text, unit: String::new(),
        };
        let customs = [metric("printf 'quoted value'"), metric(")\nprintf escaped\n#"), metric("printf 'after' ")];
        let script = build_probe_command(&customs, "testnonce");
        let output = std::process::Command::new("sh").arg("-c").arg(script).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let (_, blocks) = split_custom_sections(&text, "testnonce", &customs);
        assert_eq!(blocks.get(&0).map(String::as_str), Some("quoted value"));
        assert_eq!(blocks.get(&1).map(String::as_str), Some(""));
        assert_eq!(blocks.get(&2).map(String::as_str), Some("after"));
        assert!(!text.contains("escaped"));
    }

    #[test]
    fn outage_threshold_fires_once_and_recovery_clears_it() {
        let mut state = MonitorState::default();
        let mut sample = MonitorSample {
            tab: 1,
            protocol: "ssh".into(),
            status: "error".into(),
            ..Default::default()
        };
        for i in 1..=3u32 {
            sample.outage_started = false;
            record_failure(&mut state, &mut sample, 3, 100 + u64::from(i) * 1000);
            assert_eq!(sample.consecutive_failures, i);
            assert_eq!(sample.outage_started, i == 3);
            assert_eq!(sample.outage, i == 3);
        }
        assert_eq!(sample.outage_duration_text.as_deref(), Some("2s"));
        record_recovery(&mut state, &mut sample, 3);
        assert!(sample.recovered);
        assert_eq!(state.consecutive_failures, 0);
        assert_eq!(state.outage_since_ms, None);
    }

    #[test]
    fn derived_scales_aggregates_rates_and_outage_durations() {
        assert_eq!(compute_thermal_fill_percent(None, Some(90.0)), None);
        assert_eq!(compute_thermal_fill_percent(Some(45.0), Some(90.0)).map(|v| v.round()), Some(13.0));
        assert_eq!(compute_thermal_fill_percent(Some(67.5), Some(90.0)), Some(20.0));
        assert_eq!(compute_thermal_fill_percent(Some(90.0), Some(90.0)), Some(100.0));
        assert!((compute_thermal_fill_percent(Some(50.0), None).unwrap() - 13.3333333333).abs() < 1e-8);
        assert_eq!(compute_pcie_quality_percent(None, Some(16)), None);
        assert_eq!(compute_pcie_quality_percent(Some(4), Some(16)), Some(88.0));
        assert_eq!(compute_memory_percent(Some(1), Some(0)), None);
        assert_eq!(compute_memory_percent(Some(512), Some(1024)), Some(50.0));
        assert_eq!(format_bits_per_sec(None), "N/A");
        assert_eq!(format_bits_per_sec(Some(0.0)), "0 bps");
        assert_eq!(format_bits_per_sec(Some(125.0)), "1.0 Kbps");
        assert_eq!(format_bits_per_sec(Some(125_000.0)), "1.00 Mbps");
        assert_eq!(format_bits_per_sec(Some(12_500_000.0)), "100.00 Mbps");
        assert_eq!(format_duration_ms(9_000), "9s");
        assert_eq!(format_duration_ms(61_000), "1m 1s");
        assert_eq!(format_duration_ms(125_000), "2m 5s");
        assert_eq!(format_custom_number(142.4), "142");
        assert_eq!(format_custom_number(7.0), "7.00");
        assert_eq!(format_custom_number(0.125), "0.125");
    }

    #[test]
    fn rolling_history_stale_snapshot_sparklines_and_beep_cooldown() {
        let mut state = MonitorState::default();
        let customs = vec![MonitorCustomMetric {
            id: "sessions".into(),
            name: "Sessions".into(),
            command: "printf 7".into(),
            parse: MonitorMetricParse::Number,
            regex: None,
            display: MonitorMetricDisplay::Sparkline,
            unit: "users".into(),
        }];
        let nonce = "histnonce";
        for tick in 0..65u64 {
            let total_user = 100 + tick * 20;
            let total_idle = 800 + tick * 80;
            let stat = format!("cpu {total_user} 0 0 {total_idle} 0 0 0 0\ncpu0 {total_user} 0 0 {total_idle} 0 0 0 0\n");
            let out = format!(
                "{}\n{CUSTOM_BEGIN}{nonce}_0\n{}\n{CUSTOM_END}{nonce}_0\n",
                probe(&stat, ""),
                7 + (tick % 3)
            );
            let snap = parse_snapshot_with_customs(&out, &mut state, &customs, nonce, 1000 + tick * 1000).unwrap();
            record_snapshot_history(&mut state, &snap, 1000 + tick * 1000);
        }
        // 65 samples inside the retention window: all are kept, timestamped.
        // CPU has no delta on the first sample (no previous counters), so
        // its series starts one tick later than the others.
        assert_eq!(state.history["mem"].len(), 65);
        assert_eq!(state.history["cpu"].len(), 64);
        assert_eq!(state.history["custom:sessions"].len(), 65);
        assert_eq!(state.history["mem"].first().map(|p| p.t), Some(1000));
        assert_eq!(state.history["cpu"].first().map(|p| p.t), Some(2000));
        assert_eq!(state.history["cpu"].last().map(|p| p.t), Some(65_000));
        assert!(state.history["cpu"].iter().all(|p| p.v.is_finite()));
        assert_eq!(
            state.last_good_snapshot.as_ref().unwrap().custom[0].display_text,
            "8.00 users"
        );

        let mut failed = MonitorSample {
            tab: 1,
            status: "error".into(),
            sampled_at: 70_000,
            ..Default::default()
        };
        record_failure(&mut state, &mut failed, 1, 70_000);
        populate_sample_history_and_stale(&state, &mut failed);
        assert!(failed.stale_snapshot.is_some());
        assert_eq!(failed.last_good_sampled_at, Some(65_000));
        assert!(failed.sparklines.contains_key("cpu"));
        assert!(failed.sparklines.contains_key("custom:sessions"));

        let monitors = Monitors::default();
        let settings = MonitorSettings {
            notify_on_outage: true,
            beep_on_outage: true,
            beep_cooldown_secs: 60,
            ..MonitorSettings::default()
        };
        let s2 = MonitorSample {
            tab: 2,
            status: "error".into(),
            outage_started: true,
            ..Default::default()
        };
        let mut batch = vec![failed, s2];
        monitors.evaluate_alerts(&mut batch, &settings, 70_000);
        assert_eq!(batch[0].notice_tone.as_deref(), Some("warn"));
        assert!(batch[0].should_beep);
        assert_eq!(batch[1].notice_tone.as_deref(), Some("warn"));
        assert!(!batch[1].should_beep, "beep cooldown suppresses rapid repeat");

        let recovered = MonitorSample {
            tab: 1,
            status: "ok".into(),
            recovered: true,
            ..Default::default()
        };
        let s3 = MonitorSample {
            tab: 3,
            status: "error".into(),
            outage_started: true,
            ..Default::default()
        };
        let mut later = vec![recovered, s3];
        monitors.evaluate_alerts(&mut later, &settings, 131_000);
        assert_eq!(later[0].notice_tone.as_deref(), Some("success"));
        assert!(!later[0].should_beep);
        assert!(later[1].should_beep, "beep re-arms after cooldown window");
    }

    #[test]
    fn history_retention_drops_points_older_than_the_window() {
        let mut history: BTreeMap<String, Vec<MonitorHistoryPoint>> = BTreeMap::new();
        // One point per minute for two hours: only the last hour survives.
        for minute in 0..120u64 {
            push_history_point(&mut history, "cpu", Some(minute as f64), minute * 60_000);
        }
        let cpu = &history["cpu"];
        assert!(cpu.len() <= 61, "retention window keeps about an hour, got {}", cpu.len());
        assert_eq!(cpu.last().map(|p| p.t), Some(119 * 60_000));
        assert!(cpu.first().map(|p| p.t).is_some_and(|t| t >= 119 * 60_000 - HISTORY_WINDOW_MS));
        // Non-finite values never enter history.
        push_history_point(&mut history, "cpu", Some(f64::NAN), 120 * 60_000);
        push_history_point(&mut history, "cpu", Some(f64::INFINITY), 120 * 60_000);
        push_history_point(&mut history, "cpu", None, 120 * 60_000);
        assert_eq!(history["cpu"].last().map(|p| p.t), Some(119 * 60_000));
    }

    #[test]
    fn persisted_history_round_trips_and_trims_to_the_persistence_window() {
        let root = std::env::temp_dir().join(format!("sshboss-monitor-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let vault = sshboss_test_support::UnlockedVault;
        std::fs::create_dir_all(&root).unwrap();

        let mut history: PersistedMonitorHistory = BTreeMap::new();
        // Points every minute for an hour under one server key: only the
        // 15 minutes ending at the newest point may persist.
        let cpu: Vec<MonitorHistoryPoint> = (0..60u64)
            .map(|minute| MonitorHistoryPoint { t: 3_600_000 + minute * 60_000, v: minute as f64 })
            .collect();
        history.insert("ssh:example.test:22".into(), BTreeMap::from([("cpu".to_string(), cpu)]));
        save_persisted_history(&root, &vault, &history).unwrap();

        let loaded = load_persisted_history(&root, &vault).unwrap();
        let cpu = &loaded["ssh:example.test:22"]["cpu"];
        assert_eq!(cpu.last().map(|p| p.t), Some(3_600_000 + 59 * 60_000));
        assert!(cpu.first().map(|p| p.t).is_some_and(|t| t >= 3_600_000 + 59 * 60_000 - PERSISTED_HISTORY_WINDOW_MS));
        assert!(cpu.len() <= 16, "15-minute window at 1-minute spacing, got {}", cpu.len());

        // Junk points (zero time, non-finite) never persist.
        if let Some(cpu) = history.get_mut("ssh:example.test:22").and_then(|m| m.get_mut("cpu")) {
            cpu.push(MonitorHistoryPoint { t: 0, v: 1.0 });
            cpu.push(MonitorHistoryPoint { t: 9_999_999, v: f64::NAN });
        }
        save_persisted_history(&root, &vault, &history).unwrap();
        let reloaded = load_persisted_history(&root, &vault).unwrap();
        let cpu = &reloaded["ssh:example.test:22"]["cpu"];
        assert!(cpu.iter().all(|p| p.t > 0 && p.v.is_finite()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seed_history_recovers_points_once_and_never_overwrites_live_history() {
        let monitors = Monitors::default();
        let recovered: BTreeMap<String, Vec<MonitorHistoryPoint>> = BTreeMap::from([(
            "cpu".to_string(),
            vec![
                MonitorHistoryPoint { t: 1000, v: 10.0 },
                MonitorHistoryPoint { t: 2000, v: 20.0 },
            ],
        )]);
        monitors.seed_history(7, recovered.clone());
        {
            let reg = monitors.inner.lock().unwrap();
            let state = reg.hosts[&7].try_lock().unwrap();
            assert_eq!(state.history["cpu"].len(), 2);
            assert_eq!(state.history["cpu"][1].v, 20.0);
        }
        // A second seed (e.g. the next poll batch) must not duplicate or
        // replace what is already there.
        monitors.seed_history(7, recovered);
        let reg = monitors.inner.lock().unwrap();
        let state = reg.hosts[&7].try_lock().unwrap();
        assert_eq!(state.history["cpu"].len(), 2);
    }

    #[test]
    fn monitor_settings_validate_and_round_trip_privately() {
        let root = std::env::temp_dir().join(format!("sshboss-monitor-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let vault = sshboss_test_support::UnlockedVault;
        std::fs::create_dir_all(&root).unwrap();
        let mut doc = MonitorSettingsDocument::default();
        doc.hosts.insert("site:test".into(), MonitorHostConfig {
            enabled_metrics: vec!["cpu".into(), "net".into(), "cpu".into(), "bogus".into()],
            custom_metrics: vec![MonitorCustomMetric {
                id: "users".into(), name: "Users".into(), command: "who | wc -l".into(),
                parse: MonitorMetricParse::Number, regex: None, display: MonitorMetricDisplay::Sparkline, unit: String::new(),
            }],
            paused: false,
            ..Default::default()
        });
        let saved = save_settings(&root, &vault, doc).unwrap();
        assert_eq!(saved.hosts["site:test"].enabled_metrics, vec!["cpu", "net"]);
        assert_eq!(load_settings(&root, &vault).unwrap(), saved);
        let original = b"{broken json";
        vault.write_protected(&root, "monitor", original).unwrap();
        assert!(load_settings(&root, &vault).is_err());
        assert_eq!(vault.read_protected(&root, "monitor").unwrap().unwrap().as_slice(), original);
        let mut bad_threshold = saved.clone();
        bad_threshold.hosts.get_mut("site:test").unwrap().resource_alerts.cpu_percent = Some(101.0);
        assert!(validate_settings(bad_threshold).is_err());
        let mut bad_duration = saved.clone();
        bad_duration.hosts.get_mut("site:test").unwrap().resource_alerts.cooldown_seconds = 86401;
        assert!(validate_settings(bad_duration).is_err());
        let mut bad = saved.clone();
        bad.hosts.get_mut("site:test").unwrap().custom_metrics[0].command = "rm -rf /".into();
        // Commands are user-approved, but empty/NUL/oversized definitions are refused.
        bad.hosts.get_mut("site:test").unwrap().custom_metrics[0].command = String::new();
        assert!(save_settings(&root, &vault, bad).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn timeout_and_probe_safety() {
        for value in [json!(0), json!(-1), json!(31), json!("5"), json!(null)] {
            assert!(validate_timeout(Some(&value)).is_err());
        }
        assert_eq!(validate_timeout(Some(&json!(0.1))).unwrap(), Duration::from_millis(100));
        assert_eq!(validate_timeout(None).unwrap(), Duration::from_secs(10));
        assert!(!PROBE_COMMAND.contains("sudo"));
        assert!(!PROBE_COMMAND.contains("rm "));
    }
}

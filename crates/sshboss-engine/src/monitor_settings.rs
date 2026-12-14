//! Shared validation and normalization for persistent monitor settings.
use std::collections::BTreeSet;
use sshboss_types::{MonitorMetricDisplay, MonitorMetricParse, MonitorSettingsDocument};

pub const MAX_CUSTOM_METRICS: usize = 8;

pub fn validate_settings(mut doc: MonitorSettingsDocument) -> Result<MonitorSettingsDocument, String> {
    validate_settings_in_place(&mut doc)?;
    Ok(doc)
}

/// Validate and normalize without transferring ownership, so callers holding
/// secret-bearing custom commands can scrub the document even on error.
pub fn validate_settings_in_place(doc: &mut MonitorSettingsDocument) -> Result<(), String> {
    if doc.version != 1 { return Err("Unsupported monitor settings version.".into()); }
    let s = &doc.settings;
    if !s.interval_secs.is_finite() || !(0.1..=60.0).contains(&s.interval_secs) {
        return Err("Monitor interval must be between 0.1 and 60 seconds.".into());
    }
    if !s.connect_timeout_secs.is_finite() || !(1.0..=60.0).contains(&s.connect_timeout_secs) {
        return Err("Monitor connect timeout must be between 1 and 60 seconds.".into());
    }
    if !s.poll_timeout_secs.is_finite() || !(0.1..=30.0).contains(&s.poll_timeout_secs) {
        return Err("Monitor poll timeout must be between 0.1 and 30 seconds.".into());
    }
    if !(1..=100).contains(&s.outage_threshold) { return Err("Outage threshold must be between 1 and 100 polls.".into()); }
    if s.beep_cooldown_secs > 600 { return Err("Beep cooldown must be between 0 and 600 seconds.".into()); }
    if doc.hosts.len() > 256 { return Err("Too many monitored host configurations.".into()); }
    for (key, host) in &mut doc.hosts {
        if key.is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
            return Err("Invalid monitor host key.".into());
        }
        let alerts = &host.resource_alerts;
        for value in [alerts.cpu_percent, alerts.memory_percent, alerts.disk_percent] {
            if value.is_some_and(|v| !v.is_finite() || !(0.0..=100.0).contains(&v)) {
                return Err("Resource percentage thresholds must be between 0 and 100.".into());
            }
        }
        if alerts.gpu_temperature_c.is_some_and(|v| !v.is_finite() || !(-50.0..=200.0).contains(&v)) {
            return Err("GPU temperature threshold must be between -50 and 200 C.".into());
        }
        if alerts.sustained_seconds > 3600 || alerts.cooldown_seconds > 86400 {
            return Err("Resource alert duration or cooldown is too large.".into());
        }
        let mut seen = BTreeSet::new();
        host.enabled_metrics.retain(|metric| matches!(metric.as_str(), "cpu" | "mem" | "swap" | "disk" | "load" | "net" | "gpu") && seen.insert(metric.clone()));
        if host.custom_metrics.len() > MAX_CUSTOM_METRICS {
            return Err(format!("At most {MAX_CUSTOM_METRICS} custom metrics are allowed per server."));
        }
        let mut ids = BTreeSet::new();
        for metric in &mut host.custom_metrics {
            metric.id = metric.id.trim().to_string();
            metric.name = metric.name.trim().chars().take(80).collect();
            metric.command = metric.command.replace('\r', "").trim().to_string();
            metric.unit = metric.unit.trim().chars().take(16).collect();
            if metric.id.is_empty() || metric.id.len() > 64 || !metric.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || !ids.insert(metric.id.clone()) {
                return Err("Custom metric IDs must be unique, 1-64 ASCII letters, digits, '-' or '_'.".into());
            }
            if metric.name.is_empty() { return Err("A custom metric name is required.".into()); }
            if metric.command.is_empty() || metric.command.len() > 4096 || metric.command.contains('\0') {
                return Err("A custom metric command must be 1-4096 characters and contain no NUL.".into());
            }
            if metric.unit.chars().any(char::is_control) { return Err("Custom metric units cannot contain control characters.".into()); }
            if metric.parse == MonitorMetricParse::Regex {
                let pattern = metric.regex.as_deref().unwrap_or("").trim();
                if pattern.is_empty() || pattern.len() > 256 { return Err("A regex custom metric needs a pattern of 1-256 characters.".into()); }
                regex::Regex::new(pattern).map_err(|e| format!("Invalid custom metric regex: {e}"))?;
                metric.regex = Some(pattern.to_string());
            } else {
                metric.regex = None;
            }
            if metric.parse == MonitorMetricParse::Text { metric.display = MonitorMetricDisplay::Text; }
        }
    }
    Ok(())
}


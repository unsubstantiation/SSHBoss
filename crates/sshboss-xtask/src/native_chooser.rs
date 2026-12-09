//! Bounded native GTK file-chooser selection, kept independent of live AT-SPI
//! sockets via [`ChooserNode`] so every failure/retry/redaction invariant is
//! unit-tested deterministically.
//!
//! Pure-Rust port of the retired `tools/native_chooser.py`.

use std::fmt;
use std::path::{Path, PathBuf};

/// Abstraction over an accessible widget node inside a GTK file chooser.
pub trait ChooserNode {
    fn role_name(&mut self) -> Result<String, String>;
    fn name(&mut self) -> Result<String, String>;
    fn has_state(&mut self, state: u32) -> Result<bool, String>;
    fn query_editable_text(&mut self) -> Result<(), String>;
}

#[derive(Debug)]
pub enum ChooserError {
    Io(std::io::Error),
    InvalidArguments(String),
    Runtime(String),
}

impl fmt::Display for ChooserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::InvalidArguments(s) | Self::Runtime(s) => write!(f, "{s}"),
        }
    }
}

/// Retry the entire chooser selection up to `attempts` times; never mistake
/// cancellation for selection.
///
/// Resolves symlinks (`std::fs::canonicalize`) before sending a path to a GUI
/// process whose mount/path spelling can differ from the runner's, and
/// validates `is_file()` again on each attempt outside the retry catch.
pub fn select_existing_file(
    path: &Path,
    attempts: usize,
    mut open_chooser: impl FnMut() -> Result<(), String>,
    mut enter_path: impl FnMut(&str) -> Result<(), String>,
    mut wait_closed: impl FnMut() -> Result<(), String>,
    mut dismiss: impl FnMut() -> Result<(), String>,
    mut notice: impl FnMut(&str),
) -> Result<PathBuf, ChooserError> {
    let target = std::fs::canonicalize(path).map_err(ChooserError::Io)?;
    if attempts == 0 {
        return Err(ChooserError::InvalidArguments(
            "attempts must be positive".into(),
        ));
    }
    let target_str = target
        .to_str()
        .ok_or_else(|| {
            ChooserError::Runtime(format!(
                "Chooser target path is not valid UTF-8: {}",
                target.display()
            ))
        })?
        .to_string();

    for attempt in 1..=attempts {
        if !target.is_file() {
            return Err(ChooserError::Runtime(format!(
                "Chooser target is not a regular file: {}",
                target.display()
            )));
        }
        let step_result = open_chooser()
            .and_then(|()| enter_path(&target_str))
            .and_then(|()| wait_closed());
        match step_result {
            Ok(()) => return Ok(target),
            Err(err) => {
                if attempt == attempts {
                    return Err(ChooserError::Runtime(err));
                }
                notice(&format!(
                    "file chooser selection failed on attempt {attempt}; \
                     retrying open, absolute path entry and acceptance once"
                ));
                dismiss().map_err(ChooserError::Runtime)?;
            }
        }
    }
    unreachable!()
}

/// Enter a filename only after observing the focused editable location widget
/// and reading back the exact written path before accepting the chooser.
pub fn enter_verified_path<T>(
    path: &str,
    mut focus_chooser: impl FnMut() -> Result<(), String>,
    mut reveal_location: impl FnMut() -> Result<(), String>,
    mut wait_location: impl FnMut() -> Result<Option<T>, String>,
    mut set_location: impl FnMut(&T, &str) -> Result<bool, String>,
    mut read_location: impl FnMut(&T) -> Result<String, String>,
    mut accept: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    focus_chooser()?;
    reveal_location()?;
    let entry = wait_location()?
        .ok_or_else(|| "chooser location widget was not found".to_string())?;
    if !set_location(&entry, path)? {
        return Err("chooser location widget refused path entry".into());
    }
    if read_location(&entry)? != path {
        return Err("chooser location widget did not retain the requested path".into());
    }
    accept()
}

/// Find one unique focused editable GTK location node after chooser `Ctrl+L`.
///
/// Accepts either a named `Location` (`entry` or `text`) or the GTK unnamed
/// `text` location bar, provided it is focused, implements `EditableText`, and
/// is unambiguous. Never accepts an unnamed `entry`, `password text`, named
/// search input, or multiple matches.
pub fn focused_location_entry<N: ChooserNode>(
    candidates: impl IntoIterator<Item = N>,
    focused_state: u32,
) -> Option<N> {
    let mut matches = Vec::new();
    for mut obj in candidates {
        let Ok(role) = obj.role_name() else {
            continue;
        };
        let Ok(raw_untrimmed) = obj.name() else {
            continue;
        };
        let raw_name = raw_untrimmed.trim();
        let name = raw_name.trim_end_matches(':').trim();
        if matches!(role.as_str(), "entry" | "text")
            && (name == "Location" || (role == "text" && raw_name.is_empty()))
            && obj.has_state(focused_state) == Ok(true)
            && obj.query_editable_text().is_ok()
        {
            matches.push(obj);
        }
    }
    if matches.len() == 1 {
        matches.pop()
    } else {
        None
    }
}

/// Bounded widget metadata only: never reads text values or emits raw accessible
/// names (which can contain paths), and never queries `EditableText` or `Text`
/// on `password text` widgets.
pub fn location_diagnostics<N: ChooserNode>(
    candidates: impl IntoIterator<Item = N>,
    focused_state: u32,
    limit: usize,
) -> Vec<String> {
    let mut result = Vec::new();
    for mut obj in candidates {
        if result.len() >= limit {
            break;
        }
        let Ok(role) = obj.role_name() else {
            result.push("stale widget".into());
            continue;
        };
        if !matches!(
            role.as_str(),
            "entry" | "text" | "autocomplete" | "combo box" | "password text"
        ) {
            continue;
        }
        let Ok(raw_name) = obj.name() else {
            result.push("stale widget".into());
            continue;
        };
        let name = raw_name.trim().trim_end_matches(':').trim();
        let label = if name == "Location" {
            "location"
        } else if name.is_empty() {
            "unnamed"
        } else {
            "other"
        };
        let Ok(focused) = obj.has_state(focused_state) else {
            result.push("stale widget".into());
            continue;
        };
        let editable = if role == "password text" {
            "not-queried"
        } else if obj.query_editable_text().is_ok() {
            "yes"
        } else {
            "no"
        };
        result.push(format!(
            "role={role}, label={label}, focused={focused}, editable={editable}"
        ));
    }
    result
}

/// Bounded location wait with metadata-only diagnostics on timeout.
pub fn wait_for_location<T>(
    mut find_location: impl FnMut() -> Option<T>,
    mut diagnostics: impl FnMut() -> Vec<String>,
    mut report: impl FnMut(Vec<String>),
    timeout: f64,
    interval: f64,
    mut clock: impl FnMut() -> f64,
    mut sleep: impl FnMut(f64),
) -> Result<T, ChooserError> {
    if !(timeout > 0.0 && interval > 0.0 && timeout.is_finite() && interval.is_finite()) {
        return Err(ChooserError::InvalidArguments(
            "location wait timeout and interval must be positive".into(),
        ));
    }
    let deadline = clock() + timeout;
    loop {
        if let Some(entry) = find_location() {
            return Ok(entry);
        }
        let remaining = deadline - clock();
        if remaining <= 0.0 {
            break;
        }
        sleep(interval.min(remaining));
    }
    report(diagnostics());
    Err(ChooserError::Runtime(
        "timeout: focused chooser location input".into(),
    ))
}

//! Cross-platform local directory and file change watcher (the `notify` crate's
//! `RecommendedWatcher` on every target, so the backend follows the crate's
//! per-platform default) used by `keepuptodate` and `edit -monitor`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::PlatformError;

pub struct LocalDirWatcher {
    _watcher: RecommendedWatcher,
    pending: Arc<PendingUpdates>,
}

/// A notification batch. `rescan` also covers events without usable paths.
#[derive(Debug, Default)]
pub struct WatchUpdate {
    pub paths: Vec<PathBuf>,
    pub rescan: bool,
    pub errors: Vec<String>,
}

// Bounded state shared with notify's callback. Once paths overflow, a full
// rescan supersedes every individual path; never silently drop a change.
const MAX_PENDING_PATHS: usize = 1024;
const MAX_PENDING_ERRORS: usize = 8;
const MAX_ERROR_CHARS: usize = 512;

#[derive(Default)]
struct PendingUpdates {
    update: Mutex<WatchUpdate>,
    ready: Condvar,
}

impl PendingUpdates {
    fn push(&self, incoming: WatchUpdate) {
        let mut update = self.update.lock().expect("watcher update lock");
        update.rescan |= incoming.rescan;
        if !update.rescan {
            if incoming.paths.len() > MAX_PENDING_PATHS.saturating_sub(update.paths.len()) {
                update.rescan = true;
            } else {
                update.paths.extend(incoming.paths);
            }
        }
        if update.rescan { update.paths.clear(); }
        for error in incoming.errors {
            if update.errors.len() >= MAX_PENDING_ERRORS { break; }
            update.errors.push(error.chars().take(MAX_ERROR_CHARS).collect());
        }
        self.ready.notify_one();
    }

    fn take(&self) -> WatchUpdate {
        let mut update = self.update.lock().expect("watcher update lock");
        let mut batch = std::mem::take(&mut *update);
        batch.paths.sort();
        batch.paths.dedup();
        batch
    }
}

impl WatchUpdate {
    pub fn has_changes(&self) -> bool {
        self.rescan || !self.paths.is_empty() || !self.errors.is_empty()
    }
}

fn event_update(result: Result<Event, notify::Error>) -> Option<WatchUpdate> {
    match result {
        Err(error) => Some(WatchUpdate { rescan: true, errors: vec![error.to_string()], ..Default::default() }),
        Ok(event) if event.need_rescan() || event.paths.is_empty() => {
            Some(WatchUpdate { paths: event.paths, rescan: true, ..Default::default() })
        }
        Ok(event) if !matches!(event.kind, notify::EventKind::Access(_)) => {
            Some(WatchUpdate { paths: event.paths, ..Default::default() })
        }
        Ok(_) => None,
    }
}

impl LocalDirWatcher {
    pub fn watch(path: &Path, recursive: bool) -> Result<Self, PlatformError> {
        let pending = Arc::new(PendingUpdates::default());
        let sink = Arc::clone(&pending);
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Some(update) = event_update(res) {
                    sink.push(update);
                }
            },
            Config::default().with_poll_interval(Duration::from_millis(250)),
        )
        .map_err(|err| PlatformError::Watch(err.to_string()))?;

        let mode = if recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        watcher
            .watch(path, mode)
            .map_err(|err| PlatformError::Watch(err.to_string()))?;

        Ok(Self {
            _watcher: watcher,
            pending,
        })
    }

    /// Blocks up to `timeout` waiting for at least one notification.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<WatchUpdate> {
        let update = self.pending.update.lock().expect("watcher update lock");
        let (mut update, _) = self.pending.ready
            .wait_timeout_while(update, timeout, |state| !state.has_changes())
            .expect("watcher update lock");
        if !update.has_changes() { return None; }
        let mut batch = std::mem::take(&mut *update);
        batch.paths.sort();
        batch.paths.dedup();
        Some(batch)
    }

    /// Drains bounded notifications, including errors and rescan signals.
    pub fn drain_updates(&self) -> WatchUpdate {
        self.pending.take()
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_pathless_events_request_rescan() {
        let error = event_update(Err(notify::Error::generic("watch failed"))).unwrap();
        assert!(error.rescan);
        assert!(error.errors[0].contains("watch failed"));
        let pathless = event_update(Ok(Event::new(notify::EventKind::Other))).unwrap();
        assert!(pathless.rescan);
        assert!(pathless.has_changes());
        let flagged = Event::new(notify::EventKind::Other)
            .add_path(PathBuf::from("file"))
            .set_flag(notify::event::Flag::Rescan);
        assert!(event_update(Ok(flagged)).unwrap().rescan);
    }

    #[test]
    fn bounded_batches_overflow_to_rescan_and_preserve_errors() {
        let pending = PendingUpdates::default();
        for i in 0..=MAX_PENDING_PATHS {
            pending.push(WatchUpdate { paths: vec![PathBuf::from(i.to_string())], ..Default::default() });
        }
        for _ in 0..MAX_PENDING_ERRORS + 3 {
            pending.push(event_update(Err(notify::Error::generic("failed"))).unwrap());
        }
        let batch = pending.take();
        assert!(batch.rescan);
        assert!(batch.paths.is_empty());
        assert_eq!(batch.errors.len(), MAX_PENDING_ERRORS);
        assert!(!pending.take().has_changes());
    }

    #[test]
    fn pending_batches_coalesce_duplicate_paths_and_pathless_rescans() {
        let pending = PendingUpdates::default();
        for _ in 0..2 {
            pending.push(WatchUpdate { paths: vec![PathBuf::from("file")], ..Default::default() });
        }
        assert_eq!(pending.take().paths, vec![PathBuf::from("file")]);
        pending.push(WatchUpdate { rescan: true, ..Default::default() });
        pending.push(WatchUpdate { paths: vec![PathBuf::from("later")], ..Default::default() });
        let batch = pending.take();
        assert!(batch.rescan);
        assert!(batch.paths.is_empty());
    }

    #[test]
    fn dir_watcher_observes_newly_written_file() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-watch-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let watcher = LocalDirWatcher::watch(&dir, false).expect("start watcher");
        let sample = dir.join("hello.txt");
        std::fs::write(&sample, b"changed").unwrap();
        let observed = watcher.recv_timeout(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(observed.is_some(), "expected filesystem change notification");
    }
}

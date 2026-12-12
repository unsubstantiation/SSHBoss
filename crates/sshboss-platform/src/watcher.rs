//! Cross-platform local directory and file change watcher (the `notify` crate's
//! `RecommendedWatcher` on every target, so the backend follows the crate's
//! per-platform default) used by `keepuptodate` and `edit -monitor`.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::Mutex;
use std::time::Duration;

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::PlatformError;

pub struct LocalDirWatcher {
    _watcher: RecommendedWatcher,
    rx: Mutex<Receiver<WatchUpdate>>,
}

/// A notification batch. `rescan` also covers events without usable paths.
#[derive(Debug, Default)]
pub struct WatchUpdate {
    pub paths: Vec<PathBuf>,
    pub rescan: bool,
    pub errors: Vec<String>,
}

impl WatchUpdate {
    fn merge(&mut self, other: Self) {
        self.paths.extend(other.paths);
        self.rescan |= other.rescan;
        self.errors.extend(other.errors);
    }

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
        let (tx, rx) = mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Some(update) = event_update(res) {
                    let _ = tx.send(update);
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
            rx: Mutex::new(rx),
        })
    }

    /// Blocks up to `timeout` waiting for at least one notification.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<WatchUpdate> {
        let guard = self.rx.lock().expect("watcher receiver lock");
        let mut batch = guard.recv_timeout(timeout).ok()?;
        while let Ok(more) = guard.try_recv() {
            batch.merge(more);
        }
        batch.paths.sort();
        batch.paths.dedup();
        Some(batch)
    }

    /// Drains queued notifications, including errors and rescan signals.
    pub fn drain_updates(&self) -> WatchUpdate {
        let guard = self.rx.lock().expect("watcher receiver lock");
        let mut batch = WatchUpdate::default();
        loop {
            match guard.try_recv() {
                Ok(more) => batch.merge(more),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    batch.rescan = true;
                    batch.errors.push("filesystem notification channel closed".to_string());
                    break;
                }
            }
        }
        batch.paths.sort();
        batch.paths.dedup();
        batch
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
    fn batches_preserve_errors_and_rescan() {
        let mut batch = WatchUpdate { paths: vec![PathBuf::from("file")], ..Default::default() };
        batch.merge(event_update(Err(notify::Error::generic("failed"))).unwrap());
        assert_eq!(batch.paths, vec![PathBuf::from("file")]);
        assert!(batch.rescan);
        assert_eq!(batch.errors.len(), 1);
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

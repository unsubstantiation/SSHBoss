//! Managed local `nxproxy` processes for NX (nxagent) X2Go sessions.
//!
//! SSHBoss has no X11 client of its own: like x2goclient, an NX desktop is
//! rendered by a local `nxproxy` speaking X11 to this host's X server
//! (DISPLAY) while its agent-side connection is tunnelled over SSH.
//! This module owns finding and supervising that process; connection
//! options are built by `sshboss-proto` and the SSH tunnel lives there too.
//! Every failure is attempted and reported (spawn error, early exit,
//! readiness timeout with the proxy's own stderr tail) rather than refused
//! up front.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

/// Environment override for the nxproxy binary location.
pub const NXPROXY_ENV_OVERRIDE: &str = "SSHBOSS_NXPROXY";

/// nxproxy's stderr line once the agent connection is established
/// (nxcomp `Loop.cpp`: "Connection with remote proxy completed.").
const READY_MARKER: &str = "Connection with remote proxy completed.";
const MAX_TAIL_LINES: usize = 40;
const MAX_LINE_CHARS: usize = 400;

fn truncate_line(line: &str) -> String {
    if line.chars().count() > MAX_LINE_CHARS {
        let mut text: String = line.chars().take(MAX_LINE_CHARS).collect();
        text.push('…');
        text
    } else {
        line.to_string()
    }
}

/// Pure resolution order: explicit override, then PATH, then well-known
/// install locations. An override that does not name an existing file
/// resolves to `None` so a misconfigured override stays visible instead of
/// silently falling back to a different binary.
fn resolve_nxproxy(
    override_path: Option<PathBuf>,
    on_path: Option<PathBuf>,
    known: &[PathBuf],
    exists: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if let Some(path) = override_path {
        return exists(&path).then_some(path);
    }
    if let Some(path) = on_path {
        if exists(&path) {
            return Some(path);
        }
    }
    known.iter().find(|path| exists(path)).cloned()
}

#[cfg(not(windows))]
pub(crate) fn find_on_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&candidate) {
                    if meta.permissions().mode() & 0o111 != 0 {
                        return Some(candidate);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn find_on_path(program: &str) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|value| std::env::split_paths(&value).collect())
        .unwrap_or_default();
    let pathext = std::env::var("PATHEXT").ok();
    crate::gui_os::resolve_windows_program_in_paths(program, &dirs, pathext.as_deref())
}

fn well_known_locations() -> Vec<PathBuf> {
    let mut locations = Vec::new();
    #[cfg(windows)]
    {
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(var) {
                let base = PathBuf::from(base);
                locations.push(base.join("X2GoClient").join("nxproxy.exe"));
                locations.push(base.join("NoMachine").join("bin").join("nxproxy.exe"));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        locations.push(PathBuf::from("/opt/x2go/bin/nxproxy"));
        locations.push(PathBuf::from("/Applications/X2GoClient.app/Contents/exe/nxproxy"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        locations.push(PathBuf::from("/opt/x2go/bin/nxproxy"));
    }
    locations
}

/// Locates a usable local `nxproxy` binary: `$SSHBOSS_NXPROXY`, then
/// `PATH`, then well-known install directories (X2GoClient / NoMachine).
pub fn find_nxproxy() -> Option<PathBuf> {
    let override_path = std::env::var_os(NXPROXY_ENV_OVERRIDE)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    resolve_nxproxy(
        override_path,
        find_on_path("nxproxy"),
        &well_known_locations(),
        &|path| path.is_file(),
    )
}

/// Whether an X server endpoint is configured for nxproxy to draw into:
/// `DISPLAY` everywhere, plus `WAYLAND_DISPLAY` on Unix desktops that
/// export only that (XWayland provides the matching `DISPLAY` in practice,
/// so this is a hint, not a gate).
pub fn local_x_display_configured() -> bool {
    let has = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    has("DISPLAY") || has("WAYLAND_DISPLAY")
}

/// Best-effort owner-only permissions for the NX session directory, which
/// holds the nxproxy options file with the session cookie. Unix-only;
/// other platforms rely on the per-user temp directory.
pub fn restrict_directory_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
}

/// Human-readable installs hint used in capability refusals and logs.
pub fn nxproxy_install_hint() -> &'static str {
    "Install X2Go Client or the nxproxy package on this computer, or point SSHBOSS_NXPROXY at an nxproxy binary."
}

/// A supervised `nxproxy` child process. Output lines are forwarded to the
/// log sink given at spawn and scanned for the agent-connection marker;
/// the last stderr lines are retained for failure reports. Dropping the
/// session kills the proxy.
pub struct NxProxySession {
    child: Child,
    ready: Arc<AtomicBool>,
    readers: Vec<JoinHandle<()>>,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
}

impl NxProxySession {
    /// Spawns `program` with `args`, piping stdout/stderr into `log`
    /// (prefixed lines, e.g. `"[NX] ..."`). The environment is inherited,
    /// so `DISPLAY` keeps pointing at this host's X server exactly as
    /// nxproxy expects it.
    pub fn spawn(
        program: &Path,
        args: &[String],
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> std::io::Result<Self> {
        Self::spawn_with_environment(program, args, &[], log)
    }

    /// Same as [`Self::spawn`] with explicit environment overrides (the NX
    /// browser viewer points nxproxy at a private Xvfb display through
    /// `DISPLAY`/`XAUTHORITY` instead of this host's X server).
    pub fn spawn_with_environment(
        program: &Path,
        args: &[String],
        environment: &[(String, String)],
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> std::io::Result<Self> {
        let mut command = Command::new(program);
        command.envs(environment.iter().map(|(key, value)| (key.as_str(), value.as_str())));
        command
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn()?;
        let ready = Arc::new(AtomicBool::new(false));
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let mut readers = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            readers.push(spawn_reader(
                stdout,
                false,
                Arc::clone(&log),
                Arc::clone(&ready),
                Arc::clone(&tail),
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            readers.push(spawn_reader(
                stderr,
                true,
                Arc::clone(&log),
                Arc::clone(&ready),
                Arc::clone(&tail),
            ));
        }
        Ok(Self {
            child,
            ready,
            readers,
            stderr_tail: tail,
        })
    }

    /// Waits until nxproxy reports the agent connection completed, the
    /// process exits, or `timeout` elapses. The error carries the proxy's
    /// stderr tail so failures stay diagnosable from the app log.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.ready.load(Ordering::SeqCst) {
                return Ok(());
            }
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    return Err(format!(
                        "nxproxy exited ({status}) before connecting to the agent.{}",
                        self.tail_message()
                    ));
                }
                Ok(None) => {}
                Err(error) => return Err(format!("nxproxy status check failed: {error}")),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "nxproxy did not connect to the agent within {}s.{}",
                    timeout.as_secs(),
                    self.tail_message()
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn terminate(&mut self) {
        let _ = self.child.start_kill();
    }

    /// Last stderr lines (bounded), joined for log/error display.
    pub fn stderr_tail(&self) -> String {
        match self.stderr_tail.lock() {
            Ok(tail) => tail.iter().cloned().collect::<Vec<_>>().join("\n"),
            Err(_) => String::new(),
        }
    }

    fn tail_message(&self) -> String {
        let tail = self.stderr_tail();
        if tail.is_empty() {
            String::new()
        } else {
            format!("\n--- nxproxy output ---\n{tail}")
        }
    }
}

impl Drop for NxProxySession {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        for reader in &self.readers {
            reader.abort();
        }
    }
}

fn spawn_reader<R>(
    stream: R,
    is_stderr: bool,
    log: Arc<dyn Fn(String) + Send + Sync>,
    ready: Arc<AtomicBool>,
    tail: Arc<Mutex<VecDeque<String>>>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains(READY_MARKER) {
                ready.store(true, Ordering::SeqCst);
            }
            let text = truncate_line(line.trim_end());
            if is_stderr {
                if let Ok(mut tail) = tail.lock() {
                    if tail.len() >= MAX_TAIL_LINES {
                        tail.pop_front();
                    }
                    tail.push_back(text.clone());
                }
            }
            if !text.is_empty() {
                log(text);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_prefers_override_then_path_then_known() {
        let known = vec![PathBuf::from("/opt/x2go/bin/nxproxy")];
        let exists = |path: &Path| path == Path::new("/opt/x2go/bin/nxproxy") || path == Path::new("/usr/bin/nxproxy");
        assert_eq!(
            resolve_nxproxy(
                Some(PathBuf::from("/opt/x2go/bin/nxproxy")),
                Some(PathBuf::from("/usr/bin/nxproxy")),
                &known,
                &exists
            ),
            Some(PathBuf::from("/opt/x2go/bin/nxproxy"))
        );
        assert_eq!(
            resolve_nxproxy(None, Some(PathBuf::from("/usr/bin/nxproxy")), &known, &exists),
            Some(PathBuf::from("/usr/bin/nxproxy"))
        );
        assert_eq!(
            resolve_nxproxy(None, None, &known, &exists),
            Some(PathBuf::from("/opt/x2go/bin/nxproxy"))
        );
        // A set-but-missing override does not silently fall back.
        assert_eq!(
            resolve_nxproxy(Some(PathBuf::from("/missing/nxproxy")), Some(PathBuf::from("/usr/bin/nxproxy")), &known, &exists),
            None
        );
        assert_eq!(resolve_nxproxy(None, None, &[], &exists), None);
    }

    #[test]
    fn lines_are_truncated_for_logs() {
        let long = "x".repeat(MAX_LINE_CHARS + 10);
        let text = truncate_line(&long);
        assert!(text.chars().count() <= MAX_LINE_CHARS + 1);
        assert_eq!(truncate_line("short"), "short");
    }
}

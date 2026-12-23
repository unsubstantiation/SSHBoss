//! Temp-directory allocation and cleanup shared by the smoke harnesses
//! (`desktop_smokes`, `desktop_uri_smoke`, `android_smoke`,
//! `packaging_smokes`, `desktop_vault_smoke`): one unique-name allocator and
//! one removal guard instead of five copies of each.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Creates a uniquely named directory below `RUNNER_TEMP` (or the system temp
/// directory), named `{prefix}-{random}`.
pub(crate) fn create_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    create_unique_dir(&base, prefix)
}

/// Creates a uniquely named directory `{prefix}-{random}` below `base`.
pub(crate) fn create_unique_dir(base: &Path, prefix: &str) -> Result<PathBuf, String> {
    let dir = base.join(format!("{prefix}-{}", sshboss_crypto::random::unique_hex(8)));
    fs::create_dir(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Whether another process holds the vault lock at `lock_path`.
pub(crate) fn vault_lock_held(lock_path: &Path) -> Result<bool, String> {
    sshboss_platform::config_lock_held(lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))
}

/// A directory that is removed when the guard goes out of scope.
pub(crate) struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    /// Allocates a unique directory for `prefix` and guards it for removal.
    pub(crate) fn new(prefix: &str) -> Result<Self, String> {
        create_temp_dir(prefix).map(Self)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Joins the last `count` lines of `text` with `\n` for error reports and
/// GitHub annotations that quote a failing process's log tail.
pub(crate) fn tail_lines(text: &str, count: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(count);
    all[start..].join("\n")
}

/// Runs a captured child process. Callers supply the exact environment and
/// any stdin/stdout policy through `configure`; the common owner of spawn and
/// capture mechanics lives here.
pub(crate) fn run_captured(
    program: &str,
    args: &[&str],
    configure: impl FnOnce(&mut std::process::Command),
) -> std::io::Result<std::process::Output> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    configure(&mut command);
    command.output()
}

/// Captures a child process and applies the caller's established error wording
/// for spawn failures and nonzero exits.
pub(crate) fn run_checked_captured(
    program: &str,
    args: &[&str],
    configure: impl FnOnce(&mut std::process::Command),
    spawn_error: impl FnOnce(&std::io::Error) -> String,
    exit_error: impl FnOnce(&std::process::Output) -> String,
) -> Result<std::process::Output, String> {
    let output = run_captured(program, args, configure).map_err(|error| spawn_error(&error))?;
    if !output.status.success() {
        return Err(exit_error(&output));
    }
    Ok(output)
}

/// Recursively collects matching regular files in deterministic order. The
/// traversal follows the same path semantics as the individual smoke helpers:
/// unreadable directories are ignored and directory symlinks are traversed.
pub(crate) fn walk_files_where(
    root: &Path,
    descend: impl Fn(&Path) -> bool,
    include: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    fn visit(
        dir: &Path,
        descend: &impl Fn(&Path) -> bool,
        include: &impl Fn(&Path) -> bool,
        out: &mut Vec<PathBuf>,
    ) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        paths.sort();
        for path in paths {
            if path.is_dir() {
                if descend(&path) {
                    visit(&path, descend, include, out);
                }
            } else if path.is_file() && include(&path) {
                out.push(path);
            }
        }
    }

    let mut out = Vec::new();
    if root.is_dir() {
        visit(root, &descend, &include, &mut out);
    }
    out.sort();
    out
}

/// True when a path below `root` has one of `names` as a complete component.
pub(crate) fn relative_path_has_component(
    path: &Path,
    root: &Path,
    names: &[&str],
) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    relative.components().any(|component| {
        let text = component.as_os_str().to_string_lossy();
        names.contains(&text.as_ref())
    })
}

/// Escapes one message for a GitHub Actions workflow command.
pub(crate) fn escape_github_workflow_command(message: &str) -> String {
    message
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopbackProbeErrorPolicy {
    /// Unix treats an unexpected socket read failure as a failed check.
    StrictRead,
    /// Windows treats any read failure as proof that no response arrived.
    NoResponseOnReadError,
}

/// Sends an unauthenticated loopback request and fails if the peer answers.
/// The two OS callers differ only in read-error policy and diagnostics.
pub(crate) fn check_unauthenticated_loopback_probe(
    port: u16,
    request: &[u8],
    policy: LoopbackProbeErrorPolicy,
) -> Result<(), String> {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpStream};

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|error| match policy {
            LoopbackProbeErrorPolicy::StrictRead => {
                format!("failed to connect to {addr}: {error}")
            }
            LoopbackProbeErrorPolicy::NoResponseOnReadError => {
                format!("connect {addr}: {error}")
            }
        })?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(request)
        .and_then(|()| stream.flush())
        .map_err(|error| match policy {
            LoopbackProbeErrorPolicy::StrictRead => {
                format!("failed to write probe to {addr}: {error}")
            }
            LoopbackProbeErrorPolicy::NoResponseOnReadError => {
                format!("write probe to {addr}: {error}")
            }
        })?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut buffer = [0u8; 1024];
    match stream.read(&mut buffer) {
        Ok(0) => Ok(()),
        Ok(count) => Err(match policy {
            LoopbackProbeErrorPolicy::StrictRead => {
                "unexpected response to unauthenticated request".to_string()
            }
            LoopbackProbeErrorPolicy::NoResponseOnReadError => {
                let reply = String::from_utf8_lossy(&buffer[..count]);
                format!("Unauthenticated request received a reply: {reply}")
            }
        }),
        Err(error) => match policy {
            LoopbackProbeErrorPolicy::StrictRead
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::TimedOut
                        | ErrorKind::WouldBlock
                ) =>
            {
                Ok(())
            }
            LoopbackProbeErrorPolicy::StrictRead => {
                Err(format!("unexpected socket read error on {addr}: {error}"))
            }
            LoopbackProbeErrorPolicy::NoResponseOnReadError => Ok(()),
        },
    }
}

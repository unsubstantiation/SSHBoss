//! Native SCP wire (`scp -f` / `scp -t`) and POSIX shell metadata engine
//! (`ScpSession` implementing `RemoteSession`), porting `ScpClient.{h,cpp}`
//! with strict path-traversal rejection and POSIX shell quoting.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use sshboss_crypto::digests::{DigestAlgorithm, DigestHasher};
use sshboss_platform::terminal::LocalMetadataInfo;
use sshboss_types::{FileEntry, ProtocolScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::listing::{civil_from_days, parse_full_time_columns, parse_unix_listing_line};
use crate::sftp::HasherAsyncSink;
use crate::ssh::{SshConnectConfig, SshConnection};
use crate::tunnel::SshJumpTunnel;
use crate::{ProgressCallback, ProtoError, RateLimiter, RemoteSession, TransferRequest};

const SCP_CHUNK_SIZE: usize = 32 * 1024;
const MAX_SCP_HEADER_LINE: usize = 8 * 1024;

/// Quotes one word for a POSIX shell (`'...'`, turning embedded `'` into `'\''`),
/// matching `ScpShellQuote` in `ScpClient.cpp`.
pub fn scp_shell_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for ch in text.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Validates a remote path before passing it to a POSIX shell or `scp`:
/// non-empty and free of ASCII control characters (`0x00..=0x1f`, `0x7f`).
pub fn scp_valid_remote_path(path: &str) -> Result<(), ProtoError> {
    if path.is_empty() {
        return Err(ProtoError::Transport("The remote path is empty.".to_string()));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProtoError::Transport(
            "Remote paths containing control characters are refused by the SCP engine.".to_string(),
        ));
    }
    Ok(())
}

/// Normalizes a remote path for shell invocations, stripping non-root trailing
/// `/` and prefixing `./` if the path begins with `-` so it is never parsed as
/// a command-line option by `ls`, `rm`, `scp`, or `touch`.
pub fn prepare_remote_path(remote_path: &str) -> Result<String, ProtoError> {
    scp_valid_remote_path(remote_path)?;
    let mut p = remote_path.to_string();
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    if p.is_empty() {
        p = ".".to_string();
    } else if p.starts_with('-') {
        p = format!("./{p}");
    }
    Ok(p)
}

/// Hardens SCP downloads (`scp -f`) against malicious server filenames
/// (CVE-2018-20685 / CVE-2019-6111): rejects empty names, `.`, `..`, path
/// separators (`/` or `\`), and control characters.
pub fn validate_scp_received_name(name: &str) -> Result<(), ProtoError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ProtoError::Transport(format!(
            "Refusing unsafe filename '{name}' sent by remote scp server."
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpRecord {
    File {
        mode: u32,
        size: u64,
        name: String,
    },
    Directory {
        mode: u32,
        name: String,
    },
    EndDirectory,
    Timestamp {
        mtime: u64,
        atime: u64,
    },
    Error {
        fatal: bool,
        message: String,
    },
}

/// Parses one rcp/scp wire header line (`C`, `D`, `E`, `T`, `\x01`, `\x02`).
pub fn scp_parse_header_line(line: &str) -> Result<ScpRecord, ProtoError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return Err(ProtoError::Transport("Empty SCP header line.".to_string()));
    };

    match first {
        1 | 2 => Ok(ScpRecord::Error {
            fatal: first == 2,
            message: trimmed[1..].trim().to_string(),
        }),
        b'E' => {
            if trimmed != "E" {
                return Err(ProtoError::Transport(format!(
                    "Malformed SCP end-directory header '{trimmed}'."
                )));
            }
            Ok(ScpRecord::EndDirectory)
        }
        b'T' => {
            let parts: Vec<&str> = trimmed[1..].split(' ').collect();
            if parts.len() != 4
                || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(ProtoError::Transport(format!(
                    "Malformed SCP timestamp header '{trimmed}'."
                )));
            }
            let mtime: u64 = parts[0]
                .parse()
                .map_err(|_| ProtoError::Transport("SCP mtime overflow.".to_string()))?;
            let usec1: u64 = parts[1]
                .parse()
                .map_err(|_| ProtoError::Transport("SCP mtime usec overflow.".to_string()))?;
            let atime: u64 = parts[2]
                .parse()
                .map_err(|_| ProtoError::Transport("SCP atime overflow.".to_string()))?;
            let usec2: u64 = parts[3]
                .parse()
                .map_err(|_| ProtoError::Transport("SCP atime usec overflow.".to_string()))?;
            if usec1 >= 1_000_000 || usec2 >= 1_000_000 {
                return Err(ProtoError::Transport(
                    "SCP timestamp microseconds out of range.".to_string(),
                ));
            }
            Ok(ScpRecord::Timestamp { mtime, atime })
        }
        b'C' | b'D' => {
            let rest = &trimmed[1..];
            let (mode_str, after_mode) = rest.split_once(' ').ok_or_else(|| {
                ProtoError::Transport(format!("Malformed SCP header '{trimmed}'."))
            })?;
            if mode_str.len() != 4 || !mode_str.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return Err(ProtoError::Transport(format!(
                    "Invalid octal mode '{mode_str}' in SCP header."
                )));
            }
            let mode = u32::from_str_radix(mode_str, 8).unwrap_or(0o644);
            let (size_str, name) = after_mode.split_once(' ').ok_or_else(|| {
                ProtoError::Transport(format!("Malformed SCP size/name in '{trimmed}'."))
            })?;
            if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ProtoError::Transport(format!(
                    "Invalid size '{size_str}' in SCP header."
                )));
            }
            let size: u64 = size_str
                .parse()
                .map_err(|_| ProtoError::Transport("SCP file size overflow.".to_string()))?;
            validate_scp_received_name(name)?;
            if first == b'C' {
                Ok(ScpRecord::File {
                    mode,
                    size,
                    name: name.to_string(),
                })
            } else {
                Ok(ScpRecord::Directory {
                    mode,
                    name: name.to_string(),
                })
            }
        }
        _ => Err(ProtoError::Transport(format!(
            "Unrecognized SCP wire header '{trimmed}'."
        ))),
    }
}

pub fn scp_file_header_line(mode: u32, size: u64, name: &str) -> Result<String, ProtoError> {
    validate_scp_received_name(name)?;
    Ok(format!("C{:04o} {size} {name}\n", mode & 0o7777))
}

pub fn scp_directory_header_line(mode: u32, name: &str) -> Result<String, ProtoError> {
    validate_scp_received_name(name)?;
    Ok(format!("D{:04o} 0 {name}\n", mode & 0o7777))
}

pub fn scp_time_header_line(mtime: u64, atime: u64) -> String {
    format!("T{mtime} 0 {atime} 0\n")
}

/// Formats Unix seconds as POSIX `touch -t` UTC stamp (`YYYYMMDDhhmm.ss`).
pub fn scp_touch_stamp(seconds_since_epoch: i64) -> String {
    let ts = seconds_since_epoch.max(0);
    let days = ts.div_euclid(86_400);
    let rem = ts.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}.{second:02}")
}

pub fn scp_parse_full_time(date_text: &str, time_text: &str, offset_text: &str) -> Option<i64> {
    parse_full_time_columns(date_text, time_text, offset_text)
}

pub fn scp_says_missing(stderr_text: &str) -> bool {
    let lower = stderr_text.to_ascii_lowercase();
    lower.contains("no such file or directory")
        || lower.contains("does not exist")
        || lower.contains("not found")
        || lower.contains("nonexistent")
}

fn option_unsupported(stderr_text: &str) -> bool {
    let lower = stderr_text.to_ascii_lowercase();
    lower.contains("unrecognized option")
        || lower.contains("unknown option")
        || lower.contains("invalid option")
        || lower.contains("illegal option")
        || lower.contains("--full-time")
}

async fn read_scp_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, ProtoError> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        reader
            .read_exact(&mut byte)
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP channel closed while reading header: {e}")))?;
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() > MAX_SCP_HEADER_LINE {
            return Err(ProtoError::Transport(
                "SCP header line exceeded 8 KiB limit.".to_string(),
            ));
        }
    }
    String::from_utf8(buf)
        .map_err(|_| ProtoError::Transport("SCP header contained invalid UTF-8.".to_string()))
}

async fn read_scp_ack<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), ProtoError> {
    let mut b = [0u8; 1];
    reader
        .read_exact(&mut b)
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP channel closed awaiting ack: {e}")))?;
    match b[0] {
        0 => Ok(()),
        1 | 2 => {
            let line = read_scp_line(reader).await.unwrap_or_default();
            let msg = line.trim();
            Err(ProtoError::Transport(if msg.is_empty() {
                "Remote scp reported an error.".to_string()
            } else {
                msg.to_string()
            }))
        }
        other => Err(ProtoError::Transport(format!(
            "Remote scp sent unexpected acknowledgement byte 0x{other:02X}."
        ))),
    }
}

/// Native SCP + POSIX shell session implementing `RemoteSession`.
pub struct ScpSession {
    ssh: Arc<SshConnection>,
    dest_cfg: Option<SshConnectConfig>,
    jump_tunnel: Option<Arc<SshJumpTunnel>>,
    home_dir: String,
}

impl ScpSession {
    pub async fn connect(
        dest_cfg: &SshConnectConfig,
        tunnel_cfg: Option<&SshConnectConfig>,
        tunnel_local_port: u16,
    ) -> Result<Self, ProtoError> {
        let (ssh, jump_tunnel) = if let Some(tcfg) = tunnel_cfg {
            let jump = Arc::new(SshJumpTunnel::connect(tcfg.clone()).await?);
            let stream = match jump
                .open_destination_stream(&dest_cfg.host, dest_cfg.port, tunnel_local_port)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = jump.close().await;
                    return Err(e);
                }
            };
            let conn = match SshConnection::connect_over_stream(dest_cfg, stream).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = jump.close().await;
                    return Err(e);
                }
            };
            (Arc::new(conn), Some(jump))
        } else {
            (Arc::new(SshConnection::connect(dest_cfg).await?), None)
        };
        let mut session = match Self::from_ssh_connection(ssh, jump_tunnel.clone()).await {
            Ok(s) => s,
            Err(e) => {
                if let Some(j) = jump_tunnel {
                    let _ = j.close().await;
                }
                return Err(e);
            }
        };
        let mut stored_cfg = dest_cfg.clone();
        stored_cfg.host_key_decision = None;
        stored_cfg.event_logger = None;
        stored_cfg.danger_accept_any_host_key = false;
        stored_cfg.pinned_host_key = Some(session.ssh.observed_fingerprint().to_string());
        let _ = session.ssh.disconnect().await;
        session.dest_cfg = Some(stored_cfg);
        Ok(session)
    }

    pub async fn from_ssh_connection(
        ssh: Arc<SshConnection>,
        jump_tunnel: Option<Arc<SshJumpTunnel>>,
    ) -> Result<Self, ProtoError> {
        let out = ssh.exec_command("pwd").await?;
        let home_dir = if out.exit_code == Some(0) {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .last()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
                .to_string()
        } else {
            "/".to_string()
        };
        Ok(Self {
            ssh,
            dest_cfg: None,
            jump_tunnel,
            home_dir,
        })
    }

    pub fn observed_fingerprint(&self) -> &str {
        self.ssh.observed_fingerprint()
    }

    async fn acquire_ssh(&self) -> Result<(Arc<SshConnection>, bool), ProtoError> {
        if let Some(cfg) = &self.dest_cfg {
            let conn = if let Some(jump) = &self.jump_tunnel {
                let stream = jump.open_destination_stream(&cfg.host, cfg.port, 0).await?;
                SshConnection::connect_over_stream(cfg, stream).await?
            } else {
                SshConnection::connect(cfg).await?
            };
            Ok((Arc::new(conn), true))
        } else {
            Ok((Arc::clone(&self.ssh), false))
        }
    }

    async fn exec_one_shot(&self, cmd: &str) -> Result<crate::ssh::ExecOutput, ProtoError> {
        let (conn, owned) = self.acquire_ssh().await?;
        let res = conn.exec_command(cmd).await;
        if owned {
            let _ = conn.disconnect().await;
        }
        res
    }

    async fn run_shell_checked(&self, cmd: &str) -> Result<String, ProtoError> {
        let reply = self.exec_one_shot(cmd).await?;
        match reply.exit_code {
            Some(0) => Ok(String::from_utf8_lossy(&reply.stdout).into_owned()),
            Some(code) => {
                let err_txt = String::from_utf8_lossy(&reply.stderr).trim().to_string();
                Err(ProtoError::Transport(if err_txt.is_empty() {
                    format!("Remote command '{cmd}' failed with exit status {code}.")
                } else {
                    err_txt
                }))
            }
            None => Err(ProtoError::Transport(format!(
                "SSH channel closed without exit status while running '{cmd}'."
            ))),
        }
    }

    async fn run_ls(&self, flag: &str, path: &str) -> Result<(u32, String, String), ProtoError> {
        let quoted = scp_shell_quote(path);
        for (with_env, full_time) in [(true, true), (true, false), (false, true), (false, false)] {
            let env_prefix = if with_env { "env LC_ALL=C " } else { "" };
            let ft = if full_time { "--full-time " } else { "" };
            let cmd = format!("{env_prefix}ls -l {flag} {ft}{quoted}");
            let out = self.exec_one_shot(&cmd).await?;
            let Some(code) = out.exit_code else {
                return Err(ProtoError::Transport(
                    "Connection closed while running remote 'ls'.".to_string(),
                ));
            };
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            if code == 0 {
                return Ok((0, stdout, stderr));
            }
            if with_env && code == 127 {
                continue;
            }
            if full_time && option_unsupported(&stderr) {
                continue;
            }
            return Ok((code, stdout, stderr));
        }
        Err(ProtoError::Transport("Remote 'ls' invocation failed.".to_string()))
    }
}

#[async_trait]
impl RemoteSession for ScpSession {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::Scp
    }

    fn ssh_connection(&self) -> Option<&Arc<SshConnection>> {
        Some(&self.ssh)
    }

    // A session that dials again for every call has no connection to lose:
    // once `connect` has observed the host key it stores the dial's settings
    // and closes the probe connection, so a closed idle connection is this
    // session's resting state, not a loss - the next call dials again, and a
    // destination that will not answer says so there. Only a session handed
    // a live connection it keeps answers from that connection's own state.
    fn connection_lost(&self) -> bool {
        self.dest_cfg.is_none() && self.ssh.is_closed()
    }

    fn observed_host_key(&self) -> Option<&str> {
        Some(self.ssh.observed_fingerprint())
    }

    async fn pwd(&self) -> Result<String, ProtoError> {
        Ok(self.home_dir.clone())
    }

    async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        let (code, stdout, stderr) = self.run_ls("-d", &norm).await?;
        if code != 0 {
            if scp_says_missing(&stderr) {
                return Ok(None);
            }
            return Err(ProtoError::Transport(if stderr.trim().is_empty() {
                format!("stat '{remote_path}' failed with exit status {code}.")
            } else {
                stderr.trim().to_string()
            }));
        }
        for line in stdout.lines() {
            if let Some(mut parsed) = parse_unix_listing_line(line) {
                let leaf = remote_path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                parsed.name = leaf.to_string();
                return Ok(Some(parsed.into_file_entry()));
            }
        }
        Ok(None)
    }

    async fn list_dir(&self, remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        let (code, stdout, stderr) = self.run_ls("-a", &norm).await?;
        if code != 0 {
            return Err(ProtoError::Transport(if stderr.trim().is_empty() {
                format!("Listing '{remote_path}' failed with exit status {code}.")
            } else {
                stderr.trim().to_string()
            }));
        }
        let mut entries = Vec::new();
        for line in stdout.lines() {
            if let Some(parsed) = parse_unix_listing_line(line) {
                let entry = parsed.into_file_entry();
                // `ls -a` names the directory itself and its parent; neither
                // is a file the caller can act on.
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                entries.push(entry);
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn mkdir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        self.run_shell_checked(&format!("mkdir -- {}", scp_shell_quote(&norm)))
            .await?;
        Ok(())
    }

    async fn remove_file(&self, remote_path: &str) -> Result<(), ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        self.run_shell_checked(&format!("rm -- {}", scp_shell_quote(&norm)))
            .await?;
        Ok(())
    }

    async fn remove_dir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        self.run_shell_checked(&format!("rmdir -- {}", scp_shell_quote(&norm)))
            .await?;
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let nf = prepare_remote_path(from)?;
        let nt = prepare_remote_path(to)?;
        self.run_shell_checked(&format!(
            "mv -f -- {} {}",
            scp_shell_quote(&nf),
            scp_shell_quote(&nt)
        ))
        .await?;
        Ok(())
    }

    async fn copy_file(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let nf = prepare_remote_path(from)?;
        let nt = prepare_remote_path(to)?;
        if nf == nt {
            return Err(ProtoError::Transport(format!(
                "Cannot copy '{from}' onto itself."
            )));
        }
        let cmd = format!("cp -p -- {} {}", scp_shell_quote(&nf), scp_shell_quote(&nt));
        let reply = self.exec_one_shot(&cmd).await?;
        match reply.exit_code {
            Some(0) => Ok(()),
            Some(code) => {
                let err_txt = String::from_utf8_lossy(&reply.stderr).trim().to_string();
                let lower = err_txt.to_ascii_lowercase();
                if code == 127
                    || ((lower.contains("cp:") || lower.starts_with("cp "))
                        && (lower.contains("command not found")
                            || lower.contains("applet not found")
                            || (lower.contains("not found") && !lower.contains("no such file"))))
                {
                    return Err(ProtoError::UnsupportedCapability("cp", ProtocolScheme::Scp));
                }
                Err(ProtoError::Transport(if err_txt.is_empty() {
                    format!("Remote command '{cmd}' failed with exit status {code}.")
                } else {
                    err_txt
                }))
            }
            None => Err(ProtoError::Transport(format!(
                "SSH channel closed without exit status while running '{cmd}'."
            ))),
        }
    }

    async fn symlink(&self, target: &str, link_path: &str) -> Result<(), ProtoError> {
        scp_valid_remote_path(target)?;
        let nl = prepare_remote_path(link_path)?;
        self.run_shell_checked(&format!(
            "ln -s -- {} {}",
            scp_shell_quote(target),
            scp_shell_quote(&nl)
        ))
        .await?;
        Ok(())
    }

    async fn chmod(&self, remote_path: &str, mode: u32) -> Result<(), ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        self.run_shell_checked(&format!(
            "chmod {:04o} -- {}",
            mode & 0o7777,
            scp_shell_quote(&norm)
        ))
        .await?;
        Ok(())
    }

    async fn set_mtime(&self, remote_path: &str, mtime: i64) -> Result<(), ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        let stamp = scp_touch_stamp(mtime);
        self.run_shell_checked(&format!(
            "env TZ=UTC0 touch -t {stamp} -- {}",
            scp_shell_quote(&norm)
        ))
        .await?;
        Ok(())
    }

    async fn checksum(&self, algorithm: &str, remote_path: &str) -> Result<String, ProtoError> {
        let alg = DigestAlgorithm::parse(algorithm).ok_or_else(|| {
            ProtoError::Transport(format!("Unsupported checksum algorithm '{algorithm}'."))
        })?;
        let mut hasher = DigestHasher::new(alg);
        let mut sink = HasherAsyncSink {
            hasher: &mut hasher,
        };
        self.download(remote_path, TransferRequest::default(), &mut sink, None)
            .await?;
        Ok(hasher.finalize_hex())
    }

    async fn download(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send),
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if opts.resume_offset > 0 {
            return Err(ProtoError::Transport(
                "The SCP protocol does not support byte-offset resume.".to_string(),
            ));
        }
        let norm = prepare_remote_path(remote_path)?;
        let p_flag = if opts.preserve_time { "-p " } else { "" };
        let cmd = format!("scp {p_flag}-f -- {}", scp_shell_quote(&norm));

        let (conn, owned) = self.acquire_ssh().await?;
        let res: Result<u64, ProtoError> = async {
            let channel = conn.open_session_channel().await?;
            channel
                .exec(true, cmd.as_str())
                .await
                .map_err(|e| ProtoError::Transport(format!("Failed to start '{cmd}': {e}")))?;
            let mut stream = channel.into_stream();

            // Kick off source mode by sending initial NUL byte
            stream.write_all(&[0u8]).await.map_err(|e| {
                ProtoError::Transport(format!("SCP initial ack write failed: {e}"))
            })?;
            stream.flush().await.map_err(|e| {
                ProtoError::Transport(format!("SCP initial ack flush failed: {e}"))
            })?;

            loop {
                let line = read_scp_line(&mut stream).await?;
                match scp_parse_header_line(&line)? {
                    ScpRecord::Timestamp { .. } => {
                        stream.write_all(&[0u8]).await.map_err(|e| {
                            ProtoError::Transport(format!("SCP timestamp ack write failed: {e}"))
                        })?;
                        stream.flush().await.map_err(|e| {
                            ProtoError::Transport(format!("SCP timestamp ack flush failed: {e}"))
                        })?;
                    }
                    ScpRecord::File { size, .. } => {
                        stream.write_all(&[0u8]).await.map_err(|e| {
                            ProtoError::Transport(format!("SCP file header ack failed: {e}"))
                        })?;
                        stream.flush().await.map_err(|e| {
                            ProtoError::Transport(format!("SCP file header flush failed: {e}"))
                        })?;

                        let mut remaining = size;
                        let mut transferred = 0u64;
                        let mut buf = vec![0u8; SCP_CHUNK_SIZE];
                        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
                        while remaining > 0 {
                            let to_read = (remaining as usize).min(SCP_CHUNK_SIZE);
                            let n = stream.read(&mut buf[..to_read]).await.map_err(|e| {
                                ProtoError::Transport(format!("SCP payload read failed: {e}"))
                            })?;
                            if n == 0 {
                                return Err(ProtoError::Transport(
                                    "Remote scp closed connection mid-file.".to_string(),
                                ));
                            }
                            sink.write_all(&buf[..n]).await.map_err(|e| {
                                ProtoError::Transport(format!("SCP local sink write failed: {e}"))
                            })?;
                            remaining -= n as u64;
                            transferred += n as u64;
                            if let Some(cb) = progress {
                                cb(transferred, size);
                            }
                            if opts.speed_kbytes_per_sec > 0 {
                                sink.flush().await.map_err(|e| {
                                    ProtoError::Transport(format!(
                                        "SCP local sink flush failed: {e}"
                                    ))
                                })?;
                            }
                            limiter.consume(n).await;
                        }
                        sink.flush().await.map_err(|e| {
                            ProtoError::Transport(format!("SCP local sink flush failed: {e}"))
                        })?;

                        // Read trailing status byte from `scp -f` and acknowledge with `\0`
                        read_scp_ack(&mut stream).await?;
                        let _ = stream.write_all(&[0u8]).await;
                        let _ = stream.flush().await;
                        return Ok(transferred);
                    }
                    ScpRecord::Error { message, .. } => {
                        return Err(ProtoError::Transport(if message.is_empty() {
                            "Remote scp reported an error.".to_string()
                        } else {
                            message
                        }));
                    }
                    ScpRecord::Directory { name, .. } => {
                        return Err(ProtoError::Transport(format!(
                            "Remote path '{name}' is a directory, not a regular file."
                        )));
                    }
                    ScpRecord::EndDirectory => {
                        return Err(ProtoError::Transport(
                            "Unexpected SCP 'E' record during single-file download.".to_string(),
                        ));
                    }
                }
            }
        }
        .await;
        if owned {
            let _ = conn.disconnect().await;
        }
        res
    }

    async fn upload(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if opts.resume_offset > 0 || opts.append {
            return Err(ProtoError::Transport(
                "The SCP protocol does not support byte-offset resume or append.".to_string(),
            ));
        }
        let norm = prepare_remote_path(remote_path)?;
        let (target_arg, leaf_name) = match norm.rsplit_once('/') {
            Some(("", leaf)) => (format!("/{leaf}"), leaf.to_string()),
            Some((_dir, leaf)) => (norm.clone(), leaf.to_string()),
            None => (norm.clone(), norm.clone()),
        };
        validate_scp_received_name(&leaf_name)?;

        // SCP wire header requires exact file size upfront; buffer when caller did not supply it.
        let mut buffered_payload: Option<Vec<u8>> = None;
        let exact_size = match total_size {
            Some(sz) => sz,
            None => {
                let mut v = Vec::new();
                source.read_to_end(&mut v).await.map_err(|e| {
                    ProtoError::Transport(format!("Failed to read SCP upload source: {e}"))
                })?;
                let len = v.len() as u64;
                buffered_payload = Some(v);
                len
            }
        };

        let p_flag = if opts.preserve_time && opts.mtime.is_some() {
            "-p "
        } else {
            ""
        };
        let cmd = format!("scp {p_flag}-t -- {}", scp_shell_quote(&target_arg));

        let (conn, owned) = self.acquire_ssh().await?;
        let res: Result<u64, ProtoError> = async {
            let channel = conn.open_session_channel().await?;
            channel
                .exec(true, cmd.as_str())
                .await
                .map_err(|e| ProtoError::Transport(format!("Failed to start '{cmd}': {e}")))?;
            let mut stream = channel.into_stream();

            read_scp_ack(&mut stream).await?;

            if opts.preserve_time {
                if let Some(mtime) = opts.mtime {
                    let ts = mtime.max(0) as u64;
                    let thdr = scp_time_header_line(ts, ts);
                    stream.write_all(thdr.as_bytes()).await.map_err(|e| {
                        ProtoError::Transport(format!("SCP time header write failed: {e}"))
                    })?;
                    stream.flush().await.map_err(|e| {
                        ProtoError::Transport(format!("SCP time flush failed: {e}"))
                    })?;
                    read_scp_ack(&mut stream).await?;
                }
            }

            let mode = opts.permissions.unwrap_or(0o644);
            let chdr = scp_file_header_line(mode, exact_size, &leaf_name)?;
            stream.write_all(chdr.as_bytes()).await.map_err(|e| {
                ProtoError::Transport(format!("SCP file header write failed: {e}"))
            })?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP file header flush failed: {e}")))?;
            read_scp_ack(&mut stream).await?;

            let mut transferred = 0u64;
            let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);

            if let Some(bytes) = buffered_payload {
                for chunk in bytes.chunks(SCP_CHUNK_SIZE) {
                    stream.write_all(chunk).await.map_err(|e| {
                        ProtoError::Transport(format!("SCP data write failed: {e}"))
                    })?;
                    transferred += chunk.len() as u64;
                    if let Some(cb) = progress {
                        cb(transferred, exact_size);
                    }
                    limiter.consume(chunk.len()).await;
                }
            } else {
                let mut buf = vec![0u8; SCP_CHUNK_SIZE];
                while transferred < exact_size {
                    let want = ((exact_size - transferred) as usize).min(SCP_CHUNK_SIZE);
                    let n = source.read(&mut buf[..want]).await.map_err(|e| {
                        ProtoError::Transport(format!("SCP upload source read failed: {e}"))
                    })?;
                    if n == 0 {
                        return Err(ProtoError::Transport(format!(
                            "Upload source ended early after {transferred} of {exact_size} bytes."
                        )));
                    }
                    stream.write_all(&buf[..n]).await.map_err(|e| {
                        ProtoError::Transport(format!("SCP data write failed: {e}"))
                    })?;
                    transferred += n as u64;
                    if let Some(cb) = progress {
                        cb(transferred, exact_size);
                    }
                    limiter.consume(n).await;
                }
            }

            // Trailing NUL byte + final server ack
            stream
                .write_all(&[0u8])
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP trailer write failed: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP trailer flush failed: {e}")))?;
            read_scp_ack(&mut stream).await?;
            let _ = stream.shutdown().await;
            Ok(transferred)
        }
        .await;
        if owned {
            let _ = conn.disconnect().await;
        }
        res
    }

    async fn upload_exclusive(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        let norm = prepare_remote_path(remote_path)?;
        let (dir, leaf) = match norm.rsplit_once('/') {
            Some(("", leaf)) => ("/", leaf),
            Some((dir, leaf)) => (dir, leaf),
            None => (".", norm.as_str()),
        };
        validate_scp_received_name(leaf)?;
        let mut rnd = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let stage = if dir == "/" {
            format!("/.{leaf}.sshboss-scp-stage-{hex}")
        } else {
            format!("{dir}/.{leaf}.sshboss-scp-stage-{hex}")
        };
        let stage_q = scp_shell_quote(&stage);
        let norm_q = scp_shell_quote(&norm);
        self.run_shell_checked(&format!("(umask 077 && set -C && : > {stage_q})"))
            .await?;
        let uploaded = match self.upload(&stage, opts, source, total_size, progress).await {
            Ok(n) => n,
            Err(err) => {
                let _ = self.run_shell_checked(&format!("rm -f -- {stage_q}")).await;
                return Err(err);
            }
        };
        if let Err(err) = self
            .run_shell_checked(&format!("ln -- {stage_q} {norm_q} && rm -f -- {stage_q}"))
            .await
        {
            let _ = self.run_shell_checked(&format!("rm -f -- {stage_q}")).await;
            return Err(ProtoError::Transport(format!(
                "Exclusive SCP publish to '{norm}' failed (destination may already exist): {err}"
            )));
        }
        Ok(uploaded)
    }

    async fn realpath(&self, remote_path: &str) -> Result<String, ProtoError> {
        let target = if remote_path.is_empty() || remote_path == "." {
            return Ok(self.home_dir.clone());
        } else {
            remote_path
        };
        scp_valid_remote_path(target)?;
        let cmd = format!("cd -- {} && pwd", scp_shell_quote(target));
        let out = self.run_shell_checked(&cmd).await?;
        Ok(out
            .lines()
            .last()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string())
    }

    async fn readlink(&self, link_path: &str) -> Result<String, ProtoError> {
        let norm = prepare_remote_path(link_path)?;
        let out = self
            .run_shell_checked(&format!("readlink -- {}", scp_shell_quote(&norm)))
            .await?;
        Ok(out.trim_end_matches(['\r', '\n']).to_string())
    }

    async fn download_tree_stream(
        &self,
        remote_dir: &str,
        local_dir: &Path,
        options: &ScpTreeOptions<'_>,
    ) -> Option<Result<ScpTreeStats, ProtoError>> {
        self.download_tree(remote_dir, local_dir, options).await.transpose()
    }

    async fn upload_tree_stream(
        &self,
        local_dir: &Path,
        remote_dir: &str,
        options: &ScpTreeOptions<'_>,
    ) -> Option<Result<ScpTreeStats, ProtoError>> {
        Some(self.upload_tree(local_dir, remote_dir, options).await)
    }

    async fn exec_command(&self, command: &str) -> Result<crate::ssh::ExecOutput, ProtoError> {
        self.exec_one_shot(command).await
    }

    async fn close(&self) -> Result<(), ProtoError> {
        let res = self.ssh.disconnect().await;
        if let Some(jump) = &self.jump_tunnel {
            let _ = jump.close().await;
        }
        res
    }
}

// ---------------------------------------------------------------------------
// Recursive streams: `scp -r`'s D/E records over one exec channel.
//
// The listing walk above transfers a tree one file per exec; this is the
// protocol's own recursive mode (audit 49700ea, L1). The peer's records are
// untrusted input, so: every name is validated before it is joined to a
// destination and may never carry a separator; every record is counted
// against bounds - depth, entries, declared bytes - that match the queue's
// own tree rules; a destination that exists is refused by policy rather than
// written through; a local symbolic link is neither followed nor replaced;
// a cancel flag stops the stream at the next record or chunk; and a failed
// stream removes what it created and only that - the stage of the file in
// hand and the directories it made, left empty. Files it completed stay, as
// the walk's would. A remote symbolic link the peer would follow silently
// is refused before the stream starts (see `download_tree`).
//
// Wire order, as OpenSSH's scp has it. The source (the peer on a download,
// this client on an upload) sends, per entry, `T<mtime> 0 <atime> 0` under
// -p and then `C<mode> <size> <name>` for a file or `D<mode> 0 <name>` for
// a directory, each line answered by one byte; file data followed by a NUL,
// answered by one byte; `E` leaves a directory, answered by one byte. An
// answer of 0 acknowledges; 1 plus a line of text refuses that entry - the
// source skips a file without its bytes and a directory with its whole
// subtree, sending no `E` for it - and 2 is fatal. The source reads nothing
// before its first line, and this sink writes nothing before its first
// answer, so replies line up one to one with records.

/// Bounds on one recursive stream: the queue's own tree rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScpTreeBounds {
    /// Directories below the destination.
    pub max_depth: usize,
    /// Files and directories the stream may land in total.
    pub max_entries: u64,
    /// Bytes the stream may land, by declared sizes.
    pub max_total_bytes: u64,
}

impl Default for ScpTreeBounds {
    fn default() -> Self {
        ScpTreeBounds { max_depth: 64, max_entries: 100_000, max_total_bytes: 1 << 40 }
    }
}

/// What a stream does with a destination that already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScpExisting {
    /// Fail the stream, naming the path; nothing of the tree is overwritten.
    Refuse,
    /// Stage beside it and rename over it once the file is complete.
    Replace,
}

/// One recursive stream's outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScpTreeStats {
    pub files: u64,
    pub directories: u64,
    pub bytes: u64,
    /// Entries the accept rule left out, and entries the peer reported an
    /// error for while going on.
    pub skipped: u64,
}

/// The rules a stream runs under.
pub struct ScpTreeOptions<'a> {
    pub bounds: ScpTreeBounds,
    pub existing: ScpExisting,
    pub preserve_time: bool,
    /// Timestamps for directories too (the `preserve_time_dirs` preset).
    pub preserve_directory_times: bool,
    /// Transfer speed cap in KiB/s (`0` = unlimited).
    pub speed_kbytes_per_sec: u32,
    pub cancel: Option<&'a AtomicBool>,
    /// Sees an entry's name, whether it is a directory, its size (0 for a
    /// directory) and its mtime in seconds (-1 when unknown) - the facts the
    /// listing walk's mask sees; `false` leaves the entry out and the peer
    /// skips it.
    pub accept: Option<Box<dyn Fn(&str, bool, u64, i64) -> bool + Send + Sync>>,
    pub progress: Option<&'a ProgressCallback>,
}

impl ScpTreeOptions<'_> {
    fn accepts(&self, rel: &str, is_dir: bool, size: u64, mtime: i64) -> bool {
        self.accept.as_ref().map_or(true, |rule| rule(rel, is_dir, size, mtime))
    }

    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
    }
}

/// What one parsed record means for a recursive download: the stream's
/// decisions apart from any I/O, so the rules on untrusted records are tried
/// on records alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpTreeAction {
    /// The peer's root record: the destination directory itself.
    EnterRoot { mtime: Option<i64> },
    /// Create this directory under the current one and enter it.
    EnterDirectory { path: PathBuf, mtime: Option<i64> },
    /// Open the stage beside this file and take `size` bytes into it.
    OpenFile { path: PathBuf, stage: PathBuf, size: u64, mtime: Option<i64> },
    /// Leave the current directory.
    LeaveDirectory,
    /// Answer with an acknowledgement and nothing else.
    Acknowledge,
    /// Answer with this reason, so the peer skips the entry.
    Refuse { reason: String },
}

/// The decisions of a recursive download over the records received so far.
pub struct ScpDownloadPlan<'a> {
    root: PathBuf,
    stack: Vec<PathBuf>,
    pending_mtime: Option<i64>,
    entries: u64,
    bytes: u64,
    options: &'a ScpTreeOptions<'a>,
}

impl<'a> ScpDownloadPlan<'a> {
    pub fn new(root: &Path, options: &'a ScpTreeOptions<'a>) -> Self {
        ScpDownloadPlan {
            root: root.to_path_buf(),
            stack: Vec::new(),
            pending_mtime: None,
            entries: 0,
            bytes: 0,
            options,
        }
    }

    /// Directories open, the root included once its record has arrived.
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// The stream could not enter the directory the plan had opened: step
    /// back out so the next record lands in the right place.
    pub fn leave(&mut self) {
        self.stack.pop();
    }

    /// Decides one record. `Err` names a violation the stream cannot answer
    /// peer-side - an unsafe name, a tree past its bounds, a destination the
    /// policy refuses - and the stream stops.
    pub fn record(&mut self, record: &ScpRecord) -> Result<ScpTreeAction, ProtoError> {
        match record {
            ScpRecord::Timestamp { mtime, .. } => {
                self.pending_mtime = Some(*mtime as i64);
                Ok(ScpTreeAction::Acknowledge)
            }
            ScpRecord::Directory { name, .. } => {
                self.count_entry()?;
                validate_scp_received_name(name)?;
                let mtime = self.pending_mtime.take();
                if self.stack.is_empty() {
                    self.stack.push(self.root.clone());
                    return Ok(ScpTreeAction::EnterRoot { mtime });
                }
                if self.stack.len() > self.options.bounds.max_depth {
                    return Err(ProtoError::Transport(format!(
                        "SCP tree exceeds the directory nesting limit of {}.",
                        self.options.bounds.max_depth
                    )));
                }
                let path = self.stack.last().expect("a directory is open").join(name);
                self.contained(&path)?;
                if !self.options.accepts(name, true, 0, mtime.unwrap_or(-1)) {
                    return Ok(ScpTreeAction::Refuse {
                        reason: format!("{name}: excluded by the transfer's file mask"),
                    });
                }
                self.stack.push(path.clone());
                Ok(ScpTreeAction::EnterDirectory { path, mtime })
            }
            ScpRecord::File { size, name, .. } => {
                self.count_entry()?;
                validate_scp_received_name(name)?;
                let mtime = self.pending_mtime.take();
                let Some(dir) = self.stack.last() else {
                    return Err(ProtoError::Transport(
                        "SCP file record arrived outside any directory.".to_string(),
                    ));
                };
                let path = dir.join(name);
                self.contained(&path)?;
                if !self.options.accepts(name, false, *size, mtime.unwrap_or(-1)) {
                    return Ok(ScpTreeAction::Refuse {
                        reason: format!("{name}: excluded by the transfer's file mask"),
                    });
                }
                let total = self.bytes.saturating_add(*size);
                if total > self.options.bounds.max_total_bytes {
                    return Err(ProtoError::Transport(
                        "SCP tree exceeds the total size bound.".to_string(),
                    ));
                }
                let present = match std::fs::symlink_metadata(&path) {
                    Ok(_) => true,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => {
                        return Err(ProtoError::Transport(format!(
                            "Cannot inspect '{}': {error}",
                            path.display()
                        )));
                    }
                };
                if present && self.options.existing == ScpExisting::Refuse {
                    return Err(ProtoError::Transport(format!(
                        "'{}' already exists; the transfer refuses to overwrite it.",
                        path.display()
                    )));
                }
                self.bytes = total;
                let stage = path.with_file_name(format!("{name}.filepart"));
                Ok(ScpTreeAction::OpenFile { path, stage, size: *size, mtime })
            }
            ScpRecord::EndDirectory => {
                if self.stack.is_empty() {
                    return Err(ProtoError::Transport(
                        "SCP 'E' record arrived with no directory open.".to_string(),
                    ));
                }
                self.stack.pop();
                Ok(ScpTreeAction::LeaveDirectory)
            }
            ScpRecord::Error { .. } => Ok(ScpTreeAction::Acknowledge),
        }
    }

    fn count_entry(&mut self) -> Result<(), ProtoError> {
        self.entries += 1;
        if self.entries > self.options.bounds.max_entries {
            return Err(ProtoError::Transport(
                "SCP tree exceeds the directory entry limit.".to_string(),
            ));
        }
        Ok(())
    }

    /// A landed path is the root plus validated names: nothing after the
    /// root may be a parent, the root itself, or a platform prefix.
    fn contained(&self, path: &Path) -> Result<(), ProtoError> {
        let inside = path.strip_prefix(&self.root).is_ok_and(|rest| {
            rest.components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
        });
        if inside {
            Ok(())
        } else {
            Err(ProtoError::Transport(format!(
                "SCP record would land outside '{}'; refusing the stream.",
                self.root.display()
            )))
        }
    }

}

/// The sink's answer to one record, as the source reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScpAnswer {
    Ok,
    /// Byte 1: this entry is refused; the source skips it and goes on.
    Refused(String),
    /// Byte 2: fatal; the source stops.
    Fatal(String),
}

async fn read_scp_answer<R: AsyncRead + Unpin>(stream: &mut R) -> Result<ScpAnswer, ProtoError> {
    let mut byte = [0u8; 1];
    stream
        .read_exact(&mut byte)
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP channel closed awaiting ack: {e}")))?;
    match byte[0] {
        0 => Ok(ScpAnswer::Ok),
        code @ (1 | 2) => {
            let line = read_scp_line(stream).await.unwrap_or_default();
            let message = line.trim();
            let message = if message.is_empty() {
                "Remote scp reported an error.".to_string()
            } else {
                message.to_string()
            };
            Ok(if code == 1 { ScpAnswer::Refused(message) } else { ScpAnswer::Fatal(message) })
        }
        other => Err(ProtoError::Transport(format!(
            "Remote scp sent unexpected acknowledgement byte 0x{other:02X}."
        ))),
    }
}

impl ScpAnswer {
    /// `Err` for a fatal answer; an acknowledgement or a refusal the caller
    /// handles itself passes.
    fn fatal(self) -> Result<(), ProtoError> {
        match self {
            ScpAnswer::Ok | ScpAnswer::Refused(_) => Ok(()),
            ScpAnswer::Fatal(message) => Err(ProtoError::Transport(message)),
        }
    }
}

async fn scp_write_ack<R: AsyncWrite + Unpin>(stream: &mut R) -> Result<(), ProtoError> {
    stream
        .write_all(&[0u8])
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP acknowledgement write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP acknowledgement flush failed: {e}")))
}

/// One error record: the byte, the reason with its newlines dropped (a
/// record is one line - a newline in the reason would read as more
/// records), and the newline.
async fn scp_write_refusal<R: AsyncWrite + Unpin>(
    stream: &mut R,
    fatal: bool,
    reason: &str,
) -> Result<(), ProtoError> {
    let mut record = vec![if fatal { 2u8 } else { 1u8 }];
    record.extend(reason.bytes().filter(|byte| *byte != b'\n' && *byte != b'\r'));
    record.push(b'\n');
    stream
        .write_all(&record)
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP refusal write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ProtoError::Transport(format!("SCP refusal flush failed: {e}")))
}

/// Creates a directory the stream enters, refusing one that is a symbolic
/// link: `Ok(true)` when it was created, `Ok(false)` when it already was a
/// directory, `Err(reason)` to refuse the record with.
fn create_tree_directory(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{}: is a symbolic link", path.display()))
        }
        Ok(meta) if meta.is_dir() => Ok(false),
        Ok(_) => Err(format!("{}: not a directory", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(path)
            .map(|()| true)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Best effort: a directory's modification time through the platform's own
/// opener, which asks for write access where a read-only open of a directory is
/// refused (Windows) and records a refusal instead of dropping it; files get
/// theirs through the stage before publication (audit 6908e41, M2).
fn apply_directory_time(path: &Path, mtime: i64) {
    if mtime <= 0 {
        return;
    }
    sshboss_platform::terminal::apply_local_file_mtime(path, mtime);
}

/// Takes `size` bytes of one file into the stage.
async fn receive_scp_file<R: AsyncRead + Unpin>(
    stream: &mut R,
    file: &mut tokio::fs::File,
    size: u64,
    options: &ScpTreeOptions<'_>,
    limiter: &mut RateLimiter,
) -> Result<(), ProtoError> {
    let mut remaining = size;
    let mut transferred = 0u64;
    let mut buf = vec![0u8; SCP_CHUNK_SIZE];
    while remaining > 0 {
        if options.cancelled() {
            return Err(ProtoError::Transport("SCP tree download cancelled.".to_string()));
        }
        let to_read = (remaining as usize).min(SCP_CHUNK_SIZE);
        let n = stream
            .read(&mut buf[..to_read])
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP payload read failed: {e}")))?;
        if n == 0 {
            return Err(ProtoError::Transport(
                "SCP channel closed in the middle of a file.".to_string(),
            ));
        }
        file.write_all(&buf[..n])
            .await
            .map_err(|e| ProtoError::Transport(format!("Writing the download stage failed: {e}")))?;
        remaining -= n as u64;
        transferred += n as u64;
        if let Some(report) = options.progress {
            report(transferred, size);
        }
        limiter.consume(n).await;
    }
    Ok(())
}

/// `scp -r -f` from the sink's side: records in, a tree under `root` out.
/// Generic over the stream so the record handling is driven by a scripted
/// peer in tests.
async fn receive_scp_tree<R: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut R,
    root: &Path,
    options: &ScpTreeOptions<'_>,
) -> Result<ScpTreeStats, ProtoError> {
    std::fs::create_dir_all(root).map_err(|e| {
        ProtoError::Transport(format!("Cannot create local directory '{}': {e}", root.display()))
    })?;
    let mut plan = ScpDownloadPlan::new(root, options);
    let mut stats = ScpTreeStats::default();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut dir_times: Vec<(PathBuf, i64)> = Vec::new();
    let mut stage_in_hand: Option<PathBuf> = None;
    let mut limiter = RateLimiter::new(options.speed_kbytes_per_sec);
    let keep_times = options.preserve_time && options.preserve_directory_times;
    let outcome: Result<(), ProtoError> = async {
        loop {
            if options.cancelled() {
                return Err(ProtoError::Transport("SCP tree download cancelled.".to_string()));
            }
            let line = read_scp_line(stream).await?;
            let record = scp_parse_header_line(&line)?;
            if let ScpRecord::Error { fatal, message } = &record {
                if *fatal {
                    return Err(ProtoError::Transport(format!(
                        "Remote scp aborted the stream: {message}"
                    )));
                }
                stats.skipped += 1;
                continue;
            }
            match plan.record(&record)? {
                ScpTreeAction::Acknowledge => scp_write_ack(stream).await?,
                ScpTreeAction::EnterRoot { mtime } => {
                    if keep_times {
                        if let Some(mtime) = mtime {
                            dir_times.push((root.to_path_buf(), mtime));
                        }
                    }
                    scp_write_ack(stream).await?;
                }
                ScpTreeAction::Refuse { reason } => {
                    stats.skipped += 1;
                    scp_write_refusal(stream, false, &reason).await?;
                }
                ScpTreeAction::EnterDirectory { path, mtime } => {
                    match create_tree_directory(&path) {
                        Ok(true) => created_dirs.push(path.clone()),
                        Ok(false) => {}
                        Err(reason) => {
                            stats.skipped += 1;
                            plan.leave();
                            scp_write_refusal(stream, false, &reason).await?;
                            continue;
                        }
                    }
                    if keep_times {
                        if let Some(mtime) = mtime {
                            dir_times.push((path.clone(), mtime));
                        }
                    }
                    stats.directories += 1;
                    scp_write_ack(stream).await?;
                }
                ScpTreeAction::OpenFile { path, stage, size, mtime } => {
                    // A stale stage is this stream's to replace; a symbolic
                    // link planted at its name is removed, not followed.
                    let opened = match std::fs::symlink_metadata(&stage) {
                        Ok(_) => std::fs::remove_file(&stage).and_then(|()| std::fs::File::create(&stage)),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            std::fs::File::create(&stage)
                        }
                        Err(error) => Err(error),
                    };
                    let std_file = match opened {
                        Ok(file) => file,
                        Err(error) => {
                            stats.skipped += 1;
                            scp_write_refusal(stream, false, &format!("{}: {error}", path.display())).await?;
                            continue;
                        }
                    };
                    let mut file = tokio::fs::File::from_std(std_file);
                    stage_in_hand = Some(stage.clone());
                    scp_write_ack(stream).await?;
                    receive_scp_file(stream, &mut file, size, options, &mut limiter).await?;
                    // The source's NUL after the data is read before it is
                    // answered; an error there names what went wrong.
                    read_scp_ack(stream).await?;
                    let std_file = file.into_std().await;
                    if options.preserve_time {
                        if let Some(mtime) = mtime.filter(|seconds| *seconds > 0) {
                            let _ = std_file.set_modified(
                                std::time::SystemTime::UNIX_EPOCH
                                    + std::time::Duration::from_secs(mtime as u64),
                            );
                        }
                    }
                    drop(std_file);
                    std::fs::rename(&stage, &path).map_err(|e| {
                        ProtoError::Transport(format!("Cannot publish '{}': {e}", path.display()))
                    })?;
                    stage_in_hand = None;
                    stats.files += 1;
                    stats.bytes += size;
                    scp_write_ack(stream).await?;
                }
                ScpTreeAction::LeaveDirectory => {
                    if let Some((path, mtime)) = dir_times.pop() {
                        apply_directory_time(&path, mtime);
                    }
                    scp_write_ack(stream).await?;
                    if plan.depth() == 0 {
                        return Ok(());
                    }
                }
            }
        }
    }
    .await;
    if let Some(stage) = stage_in_hand {
        let _ = std::fs::remove_file(stage);
    }
    if let Err(error) = outcome {
        for path in created_dirs.iter().rev() {
            let _ = std::fs::remove_dir(path);
        }
        return Err(error);
    }
    Ok(stats)
}

/// Walks the local tree as `send_scp_tree` will - the same entries, the
/// same bounds - and refuses it before anything is made or sent remotely
/// when the source would refuse it mid-stream: a symbolic link, an entry
/// that is neither a plain file nor a directory, or a tree past its bounds.
/// The source keeps its own checks; this walk only moves the refusal ahead
/// of the remote mkdir and the exec, so a refused tree leaves nothing.
fn preflight_local_tree(root: &Path, bounds: &ScpTreeBounds) -> Result<(), ProtoError> {
    fn walk(dir: &Path, depth: usize, bounds: &ScpTreeBounds, entries: &mut u64) -> Result<(), ProtoError> {
        if depth > bounds.max_depth {
            return Err(ProtoError::Transport(format!(
                "SCP tree exceeds the directory nesting limit of {}.",
                bounds.max_depth
            )));
        }
        let mut children = Vec::new();
        for entry in std::fs::read_dir(dir)
            .map_err(|e| ProtoError::Transport(format!("Cannot read local directory '{}': {e}", dir.display())))?
        {
            let entry = entry.map_err(|e| ProtoError::Transport(format!("Directory iteration failed: {e}")))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| ProtoError::Transport("Non-UTF-8 file name is not supported.".to_string()))?;
            if name == "." || name == ".." {
                continue;
            }
            let path = entry.path();
            let info = sshboss_platform::terminal::stat_local_path(&path);
            if info.is_symlink {
                return Err(ProtoError::Transport(format!(
                    "Refusing to transfer local symbolic link '{}'.",
                    path.display()
                )));
            }
            if !info.exists || (!info.is_dir && !info.is_regular) {
                return Err(ProtoError::Transport(format!(
                    "Cannot inspect or transfer '{}': it is not a plain file or directory.",
                    path.display()
                )));
            }
            *entries += 1;
            if *entries > bounds.max_entries {
                return Err(ProtoError::Transport(
                    "SCP tree exceeds the directory entry limit.".to_string(),
                ));
            }
            if info.is_dir {
                children.push(path);
            }
        }
        children.sort();
        for child in children {
            walk(&child, depth + 1, bounds, entries)?;
        }
        Ok(())
    }
    walk(root, 0, bounds, &mut 0)
}

/// What the source side carries across a tree.
struct ScpUploadState {
    stats: ScpTreeStats,
    entries: u64,
    limiter: RateLimiter,
}

/// The mode a local entry carries on the wire: the platform's reading of it
/// - the permission bits where the platform has them, the read-only or
/// default mode where it has none - and never 0, which the peer would
/// apply literally.
fn local_mode(info: &LocalMetadataInfo, default: u32) -> u32 {
    match info.mode {
        0 => default,
        mode => mode & 0o7777,
    }
}

/// `scp -r -t` from the source's side: a local tree in, records out, into
/// the peer's current directory for the stream. A local symbolic link is
/// refused, not followed - the queue's rule for a remote tree - and the
/// depth bound is the guard against a link loop were that ever to change.
async fn send_scp_tree<R: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut R,
    local: &Path,
    depth: usize,
    options: &ScpTreeOptions<'_>,
    state: &mut ScpUploadState,
) -> Result<(), ProtoError> {
    if options.cancelled() {
        return Err(ProtoError::Transport("SCP tree upload cancelled.".to_string()));
    }
    if depth > options.bounds.max_depth {
        return Err(ProtoError::Transport(format!(
            "SCP tree exceeds the directory nesting limit of {}.",
            options.bounds.max_depth
        )));
    }
    let mut children: Vec<(String, PathBuf, LocalMetadataInfo)> = Vec::new();
    for entry in std::fs::read_dir(local)
        .map_err(|e| ProtoError::Transport(format!("Cannot read local directory '{}': {e}", local.display())))?
    {
        let entry = entry.map_err(|e| ProtoError::Transport(format!("Directory iteration failed: {e}")))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| ProtoError::Transport("Non-UTF-8 file name is not supported.".to_string()))?;
        if name == "." || name == ".." {
            continue;
        }
        let path = entry.path();
        // The platform's reading of the entry: the link itself is reported
        // as one, never followed; everything else is the entry's own facts.
        let info = sshboss_platform::terminal::stat_local_path(&path);
        if info.is_symlink {
            return Err(ProtoError::Transport(format!(
                "Refusing to transfer local symbolic link '{}'.",
                path.display()
            )));
        }
        if !info.exists || (!info.is_dir && !info.is_regular) {
            return Err(ProtoError::Transport(format!(
                "Cannot inspect or transfer '{}': it is not a plain file or directory.",
                path.display()
            )));
        }
        children.push((name, path, info));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path, meta) in children {
        if options.cancelled() {
            return Err(ProtoError::Transport("SCP tree upload cancelled.".to_string()));
        }
        state.entries += 1;
        if state.entries > options.bounds.max_entries {
            return Err(ProtoError::Transport(
                "SCP tree exceeds the directory entry limit.".to_string(),
            ));
        }
        let is_dir = meta.is_dir;
        let size = if is_dir { 0 } else { meta.size };
        let mtime = if meta.mtime > 0 { meta.mtime } else { -1 };
        if !options.accepts(&name, is_dir, size, mtime) {
            state.stats.skipped += 1;
            continue;
        }
        let send_time = if is_dir {
            options.preserve_time && options.preserve_directory_times
        } else {
            options.preserve_time
        };
        if send_time && mtime > 0 {
            stream
                .write_all(scp_time_header_line(mtime as u64, mtime as u64).as_bytes())
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP time header write failed: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP time header flush failed: {e}")))?;
            read_scp_answer(stream).await?.fatal()?;
        }
        if is_dir {
            let header = scp_directory_header_line(local_mode(&meta, 0o755), &name)?;
            stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP directory header write failed: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP directory header flush failed: {e}")))?;
            // A refused directory takes its whole subtree with it: the
            // source sends no `E` for it, exactly as OpenSSH's does.
            match read_scp_answer(stream).await? {
                ScpAnswer::Ok => {}
                ScpAnswer::Refused(_) => {
                    state.stats.skipped += 1;
                    continue;
                }
                ScpAnswer::Fatal(message) => return Err(ProtoError::Transport(message)),
            }
            state.stats.directories += 1;
            Box::pin(send_scp_tree(stream, &path, depth + 1, options, state)).await?;
            stream
                .write_all(b"E\n")
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP end-directory write failed: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP end-directory flush failed: {e}")))?;
            read_scp_answer(stream).await?.fatal()?;
            continue;
        }
        let total = state.stats.bytes.saturating_add(size);
        if total > options.bounds.max_total_bytes {
            return Err(ProtoError::Transport(
                "SCP tree exceeds the total size bound.".to_string(),
            ));
        }
        let header = scp_file_header_line(local_mode(&meta, 0o644), size, &name)?;
        stream
            .write_all(header.as_bytes())
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP file header write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP file header flush failed: {e}")))?;
        // A refused file is skipped without its bytes.
        match read_scp_answer(stream).await? {
            ScpAnswer::Ok => {}
            ScpAnswer::Refused(_) => {
                state.stats.skipped += 1;
                continue;
            }
            ScpAnswer::Fatal(message) => return Err(ProtoError::Transport(message)),
        }
        let mut file = tokio::fs::File::open(&path)
            .await
            .map_err(|e| ProtoError::Transport(format!("Cannot read '{}': {e}", path.display())))?;
        let mut transferred = 0u64;
        let mut buf = vec![0u8; SCP_CHUNK_SIZE];
        while transferred < size {
            if options.cancelled() {
                return Err(ProtoError::Transport("SCP tree upload cancelled.".to_string()));
            }
            let want = ((size - transferred) as usize).min(SCP_CHUNK_SIZE);
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| ProtoError::Transport(format!("Reading '{}' failed: {e}", path.display())))?;
            if n == 0 {
                return Err(ProtoError::Transport(format!(
                    "'{}' shrank during the upload.",
                    path.display()
                )));
            }
            stream
                .write_all(&buf[..n])
                .await
                .map_err(|e| ProtoError::Transport(format!("SCP data write failed: {e}")))?;
            transferred += n as u64;
            if let Some(report) = options.progress {
                report(transferred, size);
            }
            state.limiter.consume(n).await;
        }
        // The source's NUL after the data; the sink answers it.
        stream
            .write_all(&[0u8])
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP trailer write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ProtoError::Transport(format!("SCP trailer flush failed: {e}")))?;
        read_scp_answer(stream).await?.fatal()?;
        state.stats.files += 1;
        state.stats.bytes = total;
    }
    Ok(())
}

impl ScpSession {
    /// The peer's own recursive stream (`scp -r -f`) lands under `local_dir`,
    /// which is created and is the tree's root. Offered only where the peer
    /// can vouch that the tree holds no symbolic link: `scp -r` follows one
    /// silently, where the listing walk refuses it. `find` runs first; a
    /// tree with a link, or a peer where `find` cannot say, is `Ok(None)` -
    /// the walk's, which refuses the link in its own words.
    pub async fn download_tree(
        &self,
        remote_dir: &str,
        local_dir: &Path,
        options: &ScpTreeOptions<'_>,
    ) -> Result<Option<ScpTreeStats>, ProtoError> {
        let norm = prepare_remote_path(remote_dir)?;
        let found = self
            .exec_command(&format!("find {} -type l", scp_shell_quote(&norm)))
            .await?;
        if found.exit_code != Some(0) || !found.stdout.is_empty() {
            return Ok(None);
        }
        let p_flag = if options.preserve_time { "-p " } else { "" };
        let cmd = format!("scp {p_flag}-r -f -- {}", scp_shell_quote(&norm));
        let (conn, owned) = self.acquire_ssh().await?;
        let res: Result<Option<ScpTreeStats>, ProtoError> = async {
            let channel = conn.open_session_channel().await?;
            channel
                .exec(true, cmd.as_str())
                .await
                .map_err(|e| ProtoError::Transport(format!("Failed to start '{cmd}': {e}")))?;
            let mut stream = channel.into_stream();
            // `scp -f` answers the sink's first byte before it sends
            // anything (`response()` ahead of `source()` in scp.c), so the
            // sink speaks first or both wait for each other for good.
            scp_write_ack(&mut stream).await?;
            receive_scp_tree(&mut stream, local_dir, options).await.map(Some)
        }
        .await;
        if owned {
            let _ = conn.disconnect().await;
        }
        res
    }

    /// The local tree under `local_dir` goes out as one `scp -r -t` stream
    /// into `remote_dir`, which must not exist: it is created here, which is
    /// what keeps the stream from replacing anything - a sink opens its
    /// files with O_CREAT and no O_EXCL. The tree is inspected first, so a
    /// local symbolic link anywhere in it, an entry the source could not
    /// send, or a tree past its bounds refuses the upload before anything
    /// is made or sent remotely.
    pub async fn upload_tree(
        &self,
        local_dir: &Path,
        remote_dir: &str,
        options: &ScpTreeOptions<'_>,
    ) -> Result<ScpTreeStats, ProtoError> {
        let link = std::fs::symlink_metadata(local_dir)
            .map_err(|e| ProtoError::Transport(format!("Cannot inspect '{}': {e}", local_dir.display())))?;
        if !link.is_dir() || link.file_type().is_symlink() {
            return Err(ProtoError::Transport(format!(
                "Local directory '{}' changed or is a symlink.",
                local_dir.display()
            )));
        }
        if RemoteSession::stat(self, remote_dir).await?.is_some() {
            return Err(ProtoError::Transport(format!(
                "Directory destination '{remote_dir}' already exists or is not a directory."
            )));
        }
        preflight_local_tree(local_dir, &options.bounds)?;
        RemoteSession::mkdir(self, remote_dir).await?;
        let norm = prepare_remote_path(remote_dir)?;
        let p_flag = if options.preserve_time { "-p " } else { "" };
        let cmd = format!("scp {p_flag}-r -t -- {}", scp_shell_quote(&norm));
        let (conn, owned) = self.acquire_ssh().await?;
        let res: Result<ScpTreeStats, ProtoError> = async {
            let channel = conn.open_session_channel().await?;
            channel
                .exec(true, cmd.as_str())
                .await
                .map_err(|e| ProtoError::Transport(format!("Failed to start '{cmd}': {e}")))?;
            let mut stream = channel.into_stream();
            // The sink's initial acknowledgement, before any record.
            read_scp_ack(&mut stream).await?;
            let mut state = ScpUploadState {
                stats: ScpTreeStats::default(),
                entries: 0,
                limiter: RateLimiter::new(options.speed_kbytes_per_sec),
            };
            send_scp_tree(&mut stream, local_dir, 0, options, &mut state).await?;
            let _ = stream.shutdown().await;
            Ok(state.stats)
        }
        .await;
        if owned {
            let _ = conn.disconnect().await;
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_and_path_hardening_reject_traversal_and_flags() {
        assert_eq!(scp_shell_quote("it's fine.txt"), "'it'\\''s fine.txt'");
        assert_eq!(prepare_remote_path("-rf").unwrap(), "./-rf");
        assert!(scp_valid_remote_path("bad\nname").is_err());

        assert!(validate_scp_received_name("..").is_err());
        assert!(validate_scp_received_name("../passwd").is_err());
        assert!(validate_scp_received_name("sub\\evil").is_err());
        assert!(validate_scp_received_name("clean.tar.gz").is_ok());
    }

    #[test]
    fn scp_wire_headers_and_touch_stamp_match_posix_forms() {
        assert_eq!(scp_touch_stamp(1_792_128_787), "202610160533.07");
        let parsed = scp_parse_header_line("C0640 512 notes.txt\n").unwrap();
        assert_eq!(
            parsed,
            ScpRecord::File {
                mode: 0o640,
                size: 512,
                name: "notes.txt".to_string()
            }
        );
        assert!(scp_parse_header_line("C0644 10 ../escape\n").is_err());
    }

    // --- recursive streams (audit 49700ea, L1) -------------------------------

    fn tree_options(bounds: ScpTreeBounds, existing: ScpExisting) -> ScpTreeOptions<'static> {
        ScpTreeOptions {
            bounds,
            existing,
            preserve_time: true,
            preserve_directory_times: true,
            speed_kbytes_per_sec: 0,
            cancel: None,
            accept: None,
            progress: None,
        }
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("sshboss-scp-tree-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// Every file under `root`, as `dir/name` paths, sorted.
    fn tree_files(root: &Path) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .expect("read directory")
                .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                let path = dir.join(&name);
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                if path.is_dir() {
                    walk(&path, &rel, out);
                } else {
                    out.push(rel);
                }
            }
        }
        let mut out = Vec::new();
        if root.exists() {
            walk(root, "", &mut out);
        }
        out
    }

    fn upload_state() -> ScpUploadState {
        ScpUploadState { stats: ScpTreeStats::default(), entries: 0, limiter: RateLimiter::new(0) }
    }

    #[test]
    fn tree_download_plan_holds_the_untrusted_record_rules() {
        let root = temp_root("plan");
        let options = tree_options(
            ScpTreeBounds { max_depth: 1, max_entries: 10, max_total_bytes: 10 },
            ScpExisting::Refuse,
        );
        let mut plan = ScpDownloadPlan::new(&root, &options);
        assert_eq!(plan.record(&scp_parse_header_line("D0755 0 pkg\n").unwrap()).unwrap(),
            ScpTreeAction::EnterRoot { mtime: None });
        assert_eq!(plan.record(&scp_parse_header_line("T1700000000 0 1700000000 0\n").unwrap()).unwrap(),
            ScpTreeAction::Acknowledge);
        assert_eq!(plan.record(&scp_parse_header_line("D0755 0 sub\n").unwrap()).unwrap(),
            ScpTreeAction::EnterDirectory { path: root.join("sub"), mtime: Some(1_700_000_000) });
        // one level below the root is the limit of one; a second is refused
        let deep = plan.record(&scp_parse_header_line("D0755 0 deeper\n").unwrap()).unwrap_err();
        assert!(deep.to_string().contains("nesting limit"), "{deep}");
        // a traversal name is refused outright, before any path is joined:
        // by the parser, and by the plan for any record that reached it anyway
        let bad = scp_parse_header_line("C0644 4 ../x\n").unwrap_err();
        assert!(bad.to_string().contains("unsafe filename"), "{bad}");
        let bad = plan
            .record(&ScpRecord::File { mode: 0o644, size: 4, name: "../x".to_string() })
            .unwrap_err();
        assert!(bad.to_string().contains("unsafe filename"), "{bad}");
        // the byte bound counts declared sizes
        let (a, b, c) = ("C0644 4 a.txt\n", "C0644 6 b.txt\n", "C0644 1 c.txt\n");
        assert!(matches!(plan.record(&scp_parse_header_line(a).unwrap()).unwrap(),
            ScpTreeAction::OpenFile { size: 4, stage, .. } if stage == root.join("sub/a.txt.filepart")));
        assert!(plan.record(&scp_parse_header_line(b).unwrap()).is_ok());
        let big = plan.record(&scp_parse_header_line(c).unwrap()).unwrap_err();
        assert!(big.to_string().contains("total size bound"), "{big}");
        // the entry bound counts every record that lands
        assert!(plan.record(&scp_parse_header_line("E\n").unwrap()).is_ok());
        let d = "D0755 0 d\n";
        let full_options = tree_options(
            ScpTreeBounds { max_depth: 8, max_entries: 2, max_total_bytes: 1 << 40 }, ScpExisting::Refuse);
        let mut full = ScpDownloadPlan::new(&root, &full_options);
        assert!(full.record(&scp_parse_header_line("D0755 0 pkg\n").unwrap()).is_ok());
        assert!(full.record(&scp_parse_header_line(d).unwrap()).is_ok());
        let many = full.record(&scp_parse_header_line("D0755 0 e\n").unwrap()).unwrap_err();
        assert!(many.to_string().contains("entry limit"), "{many}");
        // no file outside a directory, no E without one
        let loose_options = tree_options(ScpTreeBounds::default(), ScpExisting::Refuse);
        let mut loose = ScpDownloadPlan::new(&root, &loose_options);
        let stray = loose.record(&scp_parse_header_line(a).unwrap()).unwrap_err();
        assert!(stray.to_string().contains("outside any directory"), "{stray}");
        let stray_e = loose.record(&scp_parse_header_line("E\n").unwrap()).unwrap_err();
        assert!(stray_e.to_string().contains("no directory open"), "{stray_e}");
        // an existing destination: refused by policy, or staged beside under Replace
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.txt"), b"old").unwrap();
        let refusing_options = tree_options(ScpTreeBounds::default(), ScpExisting::Refuse);
        let mut refusing = ScpDownloadPlan::new(&root, &refusing_options);
        assert!(refusing.record(&scp_parse_header_line("D0755 0 pkg\n").unwrap()).is_ok());
        assert!(refusing.record(&scp_parse_header_line("D0755 0 sub\n").unwrap()).is_ok());
        let present = refusing.record(&scp_parse_header_line(a).unwrap()).unwrap_err();
        assert!(present.to_string().contains("already exists"), "{present}");
        let replacing_options = tree_options(ScpTreeBounds::default(), ScpExisting::Replace);
        let mut replacing = ScpDownloadPlan::new(&root, &replacing_options);
        assert!(replacing.record(&scp_parse_header_line("D0755 0 pkg\n").unwrap()).is_ok());
        assert!(replacing.record(&scp_parse_header_line("D0755 0 sub\n").unwrap()).is_ok());
        assert!(matches!(replacing.record(&scp_parse_header_line(a).unwrap()).unwrap(),
            ScpTreeAction::OpenFile { path, stage, .. } if path == root.join("sub/a.txt") && stage == root.join("sub/a.txt.filepart")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The two halves meet the way each meets OpenSSH's scp: a source sends
    /// the selected directory's children as top-level records, and the sink
    /// takes a stream of one root `D` (OpenSSH's `scp -f <dir>`) and lands
    /// its contents in the local root. A source tree with a single
    /// directory at its top therefore produces exactly that stream, and
    /// `pkg` is what the sink calls its root.
    #[tokio::test]
    async fn tree_source_and_sink_round_trip_a_nested_tree_with_times() {
        let src = temp_root("src");
        std::fs::create_dir_all(src.join("pkg/sub/deeper")).unwrap();
        std::fs::write(src.join("pkg/top.txt"), b"top").unwrap();
        std::fs::write(src.join("pkg/sub/mid.bin"), vec![7u8; SCP_CHUNK_SIZE * 2 + 5]).unwrap();
        std::fs::write(src.join("pkg/sub/deeper/leaf.txt"), b"leaf").unwrap();
        let stamp = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        // Opened for writing: Windows refuses to set a time through a read-only
        // handle, where Unix allows it - the first Windows run of this case
        // (47839026132) failed on exactly that.
        std::fs::OpenOptions::new()
            .write(true)
            .open(src.join("pkg/top.txt"))
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        // A local symbolic link refuses the source before a byte moves; that
        // arm needs a link, so it is the Linux lane case's.
        let dest = temp_root("dest");
        let (mut peer, mut sink_side) = tokio::io::duplex(64);
        let (src_task, dest_task) = (src.clone(), dest.clone());
        let sender = tokio::spawn(async move {
            // the sink's initial acknowledgement, as `upload_tree` reads it
            read_scp_ack(&mut peer).await.unwrap();
            let mut state = upload_state();
            send_scp_tree(&mut peer, &src_task, 0, &tree_options(ScpTreeBounds::default(), ScpExisting::Refuse), &mut state)
                .await
                .map(|()| state.stats)
        });
        let receiver = tokio::spawn(async move {
            sink_side.write_all(&[0u8]).await.unwrap();
            receive_scp_tree(&mut sink_side, &dest_task, &tree_options(ScpTreeBounds::default(), ScpExisting::Refuse)).await
        });
        let sent = tokio::time::timeout(std::time::Duration::from_secs(60), sender)
            .await.expect("the source finished").unwrap().unwrap();
        let landed = tokio::time::timeout(std::time::Duration::from_secs(60), receiver)
            .await.expect("the sink finished").unwrap().unwrap();
        assert_eq!(sent, ScpTreeStats { files: 3, directories: 3, bytes: (SCP_CHUNK_SIZE as u64) * 2 + 5 + 3 + 4, skipped: 0 });
        // the sink counts the directories below the root, not the root itself
        assert_eq!(landed, ScpTreeStats { directories: 2, ..sent });
        assert_eq!(tree_files(&dest), vec!["sub/deeper/leaf.txt".to_string(), "sub/mid.bin".to_string(), "top.txt".to_string()]);
        assert_eq!(std::fs::read(dest.join("sub/mid.bin")).unwrap().len(), SCP_CHUNK_SIZE * 2 + 5);
        assert_eq!(std::fs::read(dest.join("sub/deeper/leaf.txt")).unwrap(), b"leaf");
        assert!(!dest.join("sub/mid.bin.filepart").exists(), "no stage is left behind");
        let landed_stamp = std::fs::metadata(dest.join("top.txt")).unwrap().modified().unwrap();
        assert_eq!(landed_stamp.duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs(), 1_700_000_000);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn tree_upload_preflight_refuses_a_past_bounds_tree_before_anything_is_sent() {
        let root = temp_root("preflight");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::write(root.join("a/b/c/leaf.txt"), b"leaf").unwrap();
        std::fs::write(root.join("top.txt"), b"top").unwrap();
        let walkable = ScpTreeBounds { max_depth: 8, max_entries: 10, max_total_bytes: 1 << 40 };
        assert!(preflight_local_tree(&root, &walkable).is_ok());
        // three directories deep is one past a limit of two
        let shallow = ScpTreeBounds { max_depth: 2, max_entries: 10, max_total_bytes: 1 << 40 };
        let deep = preflight_local_tree(&root, &shallow).unwrap_err();
        assert!(deep.to_string().contains("nesting limit"), "{deep}");
        // a, b, c, leaf.txt and top.txt are five entries
        let few = ScpTreeBounds { max_depth: 8, max_entries: 4, max_total_bytes: 1 << 40 };
        let many = preflight_local_tree(&root, &few).unwrap_err();
        assert!(many.to_string().contains("entry limit"), "{many}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn tree_source_skips_what_the_sink_refuses() {
        let src = temp_root("skip-src");
        std::fs::create_dir_all(src.join("pkg/sub")).unwrap();
        std::fs::write(src.join("pkg/top.txt"), b"top").unwrap();
        std::fs::write(src.join("pkg/no.txt"), b"no").unwrap();
        std::fs::write(src.join("pkg/sub/inner.txt"), b"inner").unwrap();
        let dest = temp_root("skip-dest");
        let (mut peer, mut sink_side) = tokio::io::duplex(64);
        let (src_task, dest_task) = (src.clone(), dest.clone());
        let sender = tokio::spawn(async move {
            read_scp_ack(&mut peer).await.unwrap();
            let mut state = upload_state();
            send_scp_tree(&mut peer, &src_task, 0, &tree_options(ScpTreeBounds::default(), ScpExisting::Refuse), &mut state)
                .await
                .map(|()| state.stats)
        });
        let receiver = tokio::spawn(async move {
            sink_side.write_all(&[0u8]).await.unwrap();
            let mut options = tree_options(ScpTreeBounds::default(), ScpExisting::Refuse);
            options.accept = Some(Box::new(|name: &str, _: bool, _: u64, _: i64| name != "sub" && name != "no.txt"));
            receive_scp_tree(&mut sink_side, &dest_task, &options).await
        });
        let sent = tokio::time::timeout(std::time::Duration::from_secs(60), sender)
            .await.expect("the source finished").unwrap().unwrap();
        let landed = tokio::time::timeout(std::time::Duration::from_secs(60), receiver)
            .await.expect("the sink finished").unwrap().unwrap();
        // the refused directory takes its subtree with it; the refused file its bytes
        assert_eq!(sent, ScpTreeStats { files: 1, directories: 1, bytes: 3, skipped: 2 });
        assert_eq!(landed, ScpTreeStats { directories: 0, ..sent });
        assert_eq!(tree_files(&dest), vec!["top.txt".to_string()]);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[tokio::test]
    async fn tree_sink_stops_at_an_unsafe_record_and_leaves_nothing_outside() {
        let root = temp_root("hostile");
        let (mut peer, mut sink_side) = tokio::io::duplex(64);
        let scripted = tokio::spawn(async move {
            peer.write_all(b"D0755 0 pkg\n").await.unwrap();
            let mut answer = [0u8; 1];
            peer.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[0], 0);
            peer.write_all(b"C0644 5 ../evil.txt\n").await.unwrap();
            let _ = peer.read_exact(&mut answer).await;
        });
        let outcome = receive_scp_tree(&mut sink_side, &root, &tree_options(ScpTreeBounds::default(), ScpExisting::Refuse)).await;
        drop(sink_side);
        let error = outcome.err().expect("an unsafe record stops the stream").to_string();
        assert!(error.contains("unsafe filename"), "{error}");
        tokio::time::timeout(std::time::Duration::from_secs(60), scripted).await.unwrap().unwrap();
        assert!(!root.join("../evil.txt").exists());
        assert!(tree_files(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cancelled_stream_stops_before_it_starts() {
        fn options_cancel(flag: &AtomicBool) -> ScpTreeOptions<'_> {
            ScpTreeOptions {
                bounds: ScpTreeBounds::default(),
                existing: ScpExisting::Refuse,
                preserve_time: false,
                preserve_directory_times: false,
                speed_kbytes_per_sec: 0,
                cancel: Some(flag),
                accept: None,
                progress: None,
            }
        }
        let flag = AtomicBool::new(true);
        assert!(options_cancel(&flag).cancelled());
        flag.store(false, Ordering::Relaxed);
        assert!(!options_cancel(&flag).cancelled());
        assert_eq!(ScpTreeBounds::default(), ScpTreeBounds { max_depth: 64, max_entries: 100_000, max_total_bytes: 1 << 40 });
    }
}

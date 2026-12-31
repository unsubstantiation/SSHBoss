//! Pure-Rust async protocol engines and fail-closed host-key / TLS verification
//! shared across Linux, Windows, and Android:
//! - `ssh`, `sftp`, `tunnel`, `proxy`: SSH-2, SFTP v3 (`copy-data` &
//!   `check-file-name`), jump-host `direct-tcpip` & SOCKS5h relay, and proxy dialer
//! - `scp`: native `scp -f`/`scp -t` wire transfer and POSIX shell engine
//! - `tls`, `webdav`, `s3`: custom `rustls` SPKI SHA-256 `PinnedPublicKey`
//!   verifier, WebDAV (`PROPFIND`/`MKCOL`/`LOCK`/`UNLOCK`/`PROPPATCH`), and
//!   AWS SigV4 S3 (resumable multipart upload + object versioning)
//! - `listing`, `ftp`: hardened `MLSD`/`MLST` + Unix/DOS/VMS `LIST` parser and
//!   async FTP / Explicit FTPS (`ftpes://`) / Implicit FTPS (`ftps://`) engine
//! - `telnet`: plain RFC 854 interactive terminal stream (no file operations)

use std::path::Path;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sshboss_types::{FileEntry, HostKeyChallenge, ProtocolScheme};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub mod desktop_frame_cache;
pub mod ftp;
mod identity;
pub mod kdrive_image;
pub mod kdrive_input;
pub mod kdrive_wire;
pub mod listing;
pub mod mosh;
pub mod nx_input;
pub mod proxy;
pub mod rdp_connector;
pub mod rdp_input;
pub mod rdp_session;
pub mod rdp_tls;
pub mod rdp_transport;
pub mod remote_desktop;
pub mod s3;
pub mod scp;
pub mod sftp;
pub mod ssh;
pub mod telnet;
pub mod tls;
pub mod tunnel;
mod uri;
pub mod webdav;
pub mod xml;
pub mod x2go_control;
pub mod x2go_share;
pub mod x2go_transport;

/// The value of response header `name`, unless it is missing or not text.
pub(crate) fn header_text<'a>(response: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    response.headers().get(name)?.to_str().ok()
}

/// Writes `bytes` and flushes the stream, one transport error per step,
/// phrased `"{what} write failed"` and `"{what} flush failed"`. Every
/// protocol handshake that pushes a frame and drains it goes through here.
pub(crate) async fn write_flush<S>(stream: &mut S, bytes: &[u8], what: &str) -> Result<(), ProtoError>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    stream
        .write_all(bytes)
        .await
        .map_err(|e| ProtoError::Transport(format!("{what} write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ProtoError::Transport(format!("{what} flush failed: {e}")))?;
    Ok(())
}

/// A strong HTTP entity tag: one quoted opaque value, no weak prefix and no
/// embedded quote or control character. Protocol-specific error text belongs to
/// the caller.
pub fn valid_strong_etag(tag: &str) -> bool {
    tag.len() >= 2
        && tag.starts_with('"')
        && tag.ends_with('"')
        && !tag[1..tag.len() - 1].contains('"')
        && !tag.chars().any(char::is_control)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("SSH host key policy rejects wildcard or unverified trust '{0}'")]
    WeakHostKeyPolicy(String),
    #[error("Host key verification required for {role} {host}:{port} ({state})")]
    HostKeyChallengeRequired {
        role: String,
        state: String,
        host: String,
        port: u16,
        fingerprint: String,
    },
    #[error("Operation '{0}' is not supported by protocol {1:?}")]
    UnsupportedCapability(&'static str, ProtocolScheme),
    #[error("{0}")]
    Transport(String),
}

/// Bound a single network read, not the whole download: local writes and
/// deliberate rate limiting occur outside this timeout. Never retry here.
async fn download_read<T, E: std::fmt::Display>(
    protocol: &str,
    timeout: Duration,
    transferred: u64,
    read: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ProtoError> {
    match tokio::time::timeout(timeout, read).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(ProtoError::Transport(format!(
            "{protocol} download stream failed after {transferred} bytes: {error}. The local file may be incomplete."
        ))),
        Err(_) => Err(ProtoError::Transport(format!(
            "{protocol} download stalled waiting for data for {} seconds after {transferred} bytes. The local file may be incomplete; verify the connection and retry only with a validated resume.",
            timeout.as_secs()
        ))),
    }
}

/// The streaming body S3 and WebDAV downloads share: stall-timed chunks
/// written to the sink with progress and the speed limiter, then a final
/// flush. `write_context`/`flush_context` open the sink error sentences.
pub(crate) async fn stream_download_body(
    response: &mut reqwest::Response,
    protocol: &str,
    timeout: std::time::Duration,
    opts: &TransferRequest,
    content_len: u64,
    sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    progress: Option<&ProgressCallback>,
    write_context: &str,
    flush_context: &str,
) -> Result<u64, ProtoError> {
    let total = opts.resume_offset + content_len;
    let mut transferred = 0u64;
    let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
    while let Some(chunk) =
        download_read(protocol, timeout, opts.resume_offset + transferred, response.chunk()).await?
    {
        sink.write_all(&chunk)
            .await
            .map_err(|e| ProtoError::Transport(format!("{write_context}: {e}")))?;
        transferred += chunk.len() as u64;
        if let Some(cb) = progress {
            cb(opts.resume_offset + transferred, total);
        }
        if opts.speed_kbytes_per_sec > 0 {
            sink.flush()
                .await
                .map_err(|e| ProtoError::Transport(format!("{flush_context}: {e}")))?;
        }
        limiter.consume(chunk.len()).await;
    }
    sink.flush()
        .await
        .map_err(|e| ProtoError::Transport(format!("{flush_context}: {e}")))?;
    Ok(transferred)
}

/// Logged when a host key is accepted through an `MD5:` pin. MD5 is a weak
/// fingerprint, so the connection is still allowed, but the user is told to
/// pin the SHA256 fingerprint instead.
pub const MD5_PIN_WARNING: &str = "Host key accepted by an MD5 fingerprint pin. MD5 is weak; pin the SHA256 fingerprint (SHA256:...) instead.";

/// Returns the fingerprint token of one pin entry, or `None` when the entry is
/// empty or names a different key algorithm than the one observed.
fn pin_fingerprint_token<'a>(candidate: &'a str, observed_key_type: &str) -> Option<&'a str> {
    let tokens: Vec<&str> = candidate.split_whitespace().collect();
    match tokens.as_slice() {
        [single] => Some(*single),
        [alg, fp] | [alg, _, fp, ..] => {
            if !observed_key_type.is_empty() && !alg.eq_ignore_ascii_case(observed_key_type) {
                None
            } else {
                Some(*fp)
            }
        }
        [] => None,
    }
}

/// What kind of pin entry accepted an observed host key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyMatch {
    /// A SHA-256 fingerprint or a public key.
    Fingerprint,
    /// A legacy MD5 fingerprint. It is allowed, and the caller must warn.
    Md5,
    /// The `*` wildcard entry.
    Wildcard,
}

/// Returns what accepted the observed key, if any entry of `pin_spec` matches.
/// Entries are checked in order, and the first matching entry decides.
fn ssh_pin_match(
    pin_spec: &str,
    observed_key_type: &str,
    observed_sha256: &str,
    observed_md5: &str,
) -> Option<HostKeyMatch> {
    for candidate in pin_spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(fp_tok) = pin_fingerprint_token(candidate, observed_key_type) else {
            continue;
        };

        if fp_tok == observed_sha256 {
            return Some(HostKeyMatch::Fingerprint);
        }
        if let Some(rest) = fp_tok
            .strip_prefix("SHA256:")
            .or_else(|| fp_tok.strip_prefix("sha256:"))
        {
            if observed_sha256
                .strip_prefix("SHA256:")
                .is_some_and(|obs| obs == rest.trim_end_matches('='))
            {
                return Some(HostKeyMatch::Fingerprint);
            }
        }
        if !observed_md5.is_empty() {
            let norm_md5 = fp_tok
                .strip_prefix("MD5:")
                .or_else(|| fp_tok.strip_prefix("md5:"))
                .unwrap_or(fp_tok);
            if observed_md5
                .strip_prefix("MD5:")
                .is_some_and(|obs| obs.eq_ignore_ascii_case(norm_md5))
            {
                return Some(HostKeyMatch::Md5);
            }
        }
    }
    None
}

/// True when the host key that [`evaluate_host_key_extended`] accepts was
/// accepted by an MD5 entry, so the caller can log [`MD5_PIN_WARNING`].
/// It follows the evaluator's order: an explicit pin decides alone, and the
/// known-hosts entry is consulted only when no pin is set. Both pinned and
/// known-hosts entries may be written with or without the `MD5:` prefix.
pub fn host_key_accepted_by_md5(
    pinned: Option<&str>,
    known_hosts_match: Option<&str>,
    observed_key_type: &str,
    observed_sha256: &str,
    observed_md5: &str,
) -> bool {
    let decisive = match pinned.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => ssh_pin_match(pin, observed_key_type, observed_sha256, observed_md5),
        None => known_hosts_match.and_then(|existing| {
            ssh_pin_match(existing, observed_key_type, observed_sha256, observed_md5)
        }),
    };
    decisive == Some(HostKeyMatch::Md5)
}

/// Extended SSH host-key evaluator supporting SHA-256, legacy MD5, and
/// `<algorithm> [bits] <fingerprint>` pins while preserving fail-closed rules.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_host_key_extended(
    tab_id: u64,
    role: &str,
    host: &str,
    port: u16,
    pinned: Option<&str>,
    known_hosts_match: Option<&str>,
    observed_key_type: &str,
    observed_sha256: &str,
    observed_md5: &str,
) -> Result<(), Result<HostKeyChallenge, ProtoError>> {
    if let Some(pin) = pinned.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = pin.to_ascii_lowercase();
        if lower == "*" || lower == "acceptnew" || lower == "any" || lower == "none" {
            return Err(Err(ProtoError::WeakHostKeyPolicy(pin.to_string())));
        }
        if ssh_pin_match(pin, observed_key_type, observed_sha256, observed_md5).is_some() {
            return Ok(());
        }
        return Err(Ok(HostKeyChallenge {
            tab_id,
            role: role.to_string(),
            state: "changed".to_string(),
            host: host.to_string(),
            port,
            fingerprint: observed_sha256.to_string(),
        }));
    }

    match known_hosts_match {
        Some(existing)
            if ssh_pin_match(existing, observed_key_type, observed_sha256, observed_md5).is_some() =>
        {
            Ok(())
        }
        Some(_) => Err(Ok(HostKeyChallenge {
            tab_id,
            role: role.to_string(),
            state: "changed".to_string(),
            host: host.to_string(),
            port,
            fingerprint: observed_sha256.to_string(),
        })),
        None => Err(Ok(HostKeyChallenge {
            tab_id,
            role: role.to_string(),
            state: "unknown".to_string(),
            host: host.to_string(),
            port,
            fingerprint: observed_sha256.to_string(),
        })),
    }
}

/// Byte-transfer parameters shared across SFTP, SCP, FTP/FTPS, WebDAV, and S3.
#[derive(Debug, Clone, Default)]
pub struct TransferRequest {
    pub resume_offset: u64,
    pub append: bool,
    pub preserve_time: bool,
    pub mtime: Option<i64>,
    pub permissions: Option<u32>,
    /// Optional transfer speed cap in KiB/s (`0` = unlimited).
    pub speed_kbytes_per_sec: u32,
    /// Optional S3 object version identifier for versioned downloads.
    pub version_id: Option<String>,
}

pub type ProgressCallback = dyn Fn(u64, u64) + Send + Sync;

/// Shared async token-schedule rate limiter enforcing `-speed=<KiB/s>`.
pub struct RateLimiter {
    limit_kbytes_per_sec: u32,
    bytes_transferred: u64,
    started_at: Option<Instant>,
}

impl RateLimiter {
    pub const fn new(limit_kbytes_per_sec: u32) -> Self {
        Self {
            limit_kbytes_per_sec,
            bytes_transferred: 0,
            started_at: None,
        }
    }

    pub async fn consume(&mut self, bytes: usize) {
        if self.limit_kbytes_per_sec == 0 || bytes == 0 {
            return;
        }
        self.bytes_transferred += bytes as u64;
        let now = Instant::now();
        // Account for the first chunk too: a response delivered in one chunk
        // must not bypass the limit entirely.
        let start = *self.started_at.get_or_insert(now);
        let target_ms =
            (self.bytes_transferred * 1000) / (u64::from(self.limit_kbytes_per_sec) * 1024);
        let elapsed_ms = now.duration_since(start).as_millis() as u64;
        if target_ms > elapsed_ms {
            tokio::time::sleep(Duration::from_millis(target_ms - elapsed_ms)).await;
        }
    }
}

/// Async remote filesystem & transfer session implemented by each pure-Rust
/// protocol engine (`sftp`, `scp`, `ftp`/`ftps`/`ftpes`, `webdav`, and `s3`).
#[async_trait]
pub trait RemoteSession: Send + Sync {
    fn scheme(&self) -> ProtocolScheme;
    /// Opaque endpoint/account scope for adopting a captured upload operation.
    /// Implement only from this live session's trusted configuration, never from
    /// the operation record or a UI-supplied digest. Not an authorization token;
    /// default refusal prevents a scheme match from authorizing adoption.
    fn captured_upload_scope(&self) -> Option<String> { None }

    async fn pwd(&self) -> Result<String, ProtoError>;
    async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError>;
    async fn list_dir(&self, remote_path: &str) -> Result<Vec<FileEntry>, ProtoError>;
    async fn mkdir(&self, remote_path: &str) -> Result<(), ProtoError>;
    async fn remove_file(&self, remote_path: &str) -> Result<(), ProtoError>;
    async fn remove_dir(&self, remote_path: &str) -> Result<(), ProtoError>;
    async fn rename(&self, from: &str, to: &str) -> Result<(), ProtoError>;
    async fn copy_file(&self, from: &str, to: &str) -> Result<(), ProtoError>;
    async fn symlink(&self, target: &str, link_path: &str) -> Result<(), ProtoError>;
    async fn chmod(&self, remote_path: &str, mode: u32) -> Result<(), ProtoError>;
    async fn set_mtime(&self, remote_path: &str, mtime: i64) -> Result<(), ProtoError>;
    async fn checksum(&self, algorithm: &str, remote_path: &str) -> Result<String, ProtoError>;
    async fn download(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send),
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError>;
    /// Read only the representation matching the supplied strong ETag.
    async fn download_if_match(
        &self, _remote_path: &str, _etag: &str, _opts: TransferRequest,
        _sink: &mut (dyn AsyncWrite + Unpin + Send), _progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("conditional download", self.scheme()))
    }
    /// Compare a local prefix against an ETag-pinned remote representation.
    async fn verify_prefix_if_match(
        &self, _remote_path: &str, _etag: &str, _prefix_len: u64, _total_len: u64,
        _prefix: &mut (dyn AsyncRead + Unpin + Send), _version_id: Option<&str>, _speed_kbytes_per_sec: u32,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("verified resume", self.scheme()))
    }
    /// Obtain WebDAV resource metadata and its ETag from the same PROPFIND.
    async fn dav_stat_with_etag(&self, _remote_path: &str) -> Result<(Option<FileEntry>, Option<String>), ProtoError> {
        Err(ProtoError::UnsupportedCapability("WebDAV stat with ETag", self.scheme()))
    }
    /// Move a WebDAV resource only if its source ETag matches and the target is absent.
    async fn dav_move_if_match(&self, _from: &str, _to: &str, _etag: &str, _is_dir: bool) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("conditional no-replace move", self.scheme()))
    }
    /// Rename within one session, refusing to replace anything at `to`.
    ///
    /// A move's rule is a new destination, and `rename` above does not promise
    /// one: OpenSSH's `posix-rename` replaces atomically and most servers'
    /// plain rename replaces too. An implementation asks for the destination
    /// first and refuses when it is there or cannot be looked at (`Ok(None)`
    /// is the only "absent"), then sends the one request the server refuses
    /// on a taken destination - for SFTP the v3 `SSH_FXP_RENAME`, never the
    /// extension. One request, no copy, no delete: a refusal leaves the source
    /// where it was, and a lost answer means "not confirmed", never "rolled
    /// back". The window between the check and the request is the caller's
    /// documented residual risk.
    async fn rename_no_replace(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("no-replace rename", self.scheme()))
    }
    /// Remove only the representation matching the supplied strong ETag.
    async fn remove_if_match(&self, _remote_path: &str, _etag: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("conditional delete", self.scheme()))
    }
    async fn upload(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError>;
    /// FTP STOU uploads to a server-created unique temporary name.
    async fn upload_ftp_unique(
        &self, _directory: &str, _opts: TransferRequest,
        _source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>,
        _progress: Option<&ProgressCallback>,
    ) -> Result<(u64, String), ProtoError> {
        Err(ProtoError::UnsupportedCapability("FTP unique upload", self.scheme()))
    }
    /// Create a new destination atomically, failing if any entry already exists.
    /// Implementations must not silently fall back to an overwriting upload.
    async fn upload_exclusive(
        &self,
        _remote_path: &str,
        _opts: TransferRequest,
        _source: &mut (dyn AsyncRead + Unpin + Send),
        _total_size: Option<u64>,
        _progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("exclusive upload", self.scheme()))
    }
    /// Replace only if the server atomically matches the supplied strong ETag.
    async fn upload_if_match(
        &self, _remote_path: &str, _etag: &str, _opts: TransferRequest,
        _source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>,
        _progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("conditional overwrite", self.scheme()))
    }
    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn realpath(&self, remote_path: &str) -> Result<String, ProtoError> {
        Ok(remote_path.to_string())
    }
    async fn readlink(&self, _link_path: &str) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("readlink", self.scheme()))
    }
    /// The session's own recursive stream for a directory download, when it
    /// has one that can be offered safely; `None` leaves the tree to the
    /// listing walk, which every session supports. `ScpSession` answers
    /// `Some` unless the peer cannot vouch that the tree holds no symbolic
    /// link.
    async fn download_tree_stream(
        &self,
        _remote_dir: &str,
        _local_dir: &Path,
        _options: &scp::ScpTreeOptions<'_>,
    ) -> Option<Result<scp::ScpTreeStats, ProtoError>> {
        None
    }
    /// The session's own recursive stream for a directory upload, when it
    /// has one; `None` leaves the tree to the listing walk. `ScpSession`
    /// always answers `Some` - an upload follows no remote link.
    async fn upload_tree_stream(
        &self,
        _local_dir: &Path,
        _remote_dir: &str,
        _options: &scp::ScpTreeOptions<'_>,
    ) -> Option<Result<scp::ScpTreeStats, ProtoError>> {
        None
    }
    async fn exec_command(&self, _command: &str) -> Result<ssh::ExecOutput, ProtoError> {
        Err(ProtoError::UnsupportedCapability("exec", self.scheme()))
    }
    async fn checksum_server_only(
        &self,
        _algorithm: &str,
        _remote_path: &str,
    ) -> Result<Option<String>, ProtoError> {
        Ok(None)
    }
    async fn dav_lock(&self, _remote_path: &str, _timeout_secs: u32) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("dav_lock", self.scheme()))
    }
    async fn dav_unlock(&self, _remote_path: &str, _token: Option<&str>) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("dav_unlock", self.scheme()))
    }
    async fn dav_active_lock_token(&self, _remote_path: &str) -> Result<Option<String>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("dav_lock", self.scheme()))
    }
    /// Return the current S3 object's ETag, or None if it does not exist.
    /// Obtain an ETag for exactly the requested S3 version.
    async fn s3_get_version_etag(&self, _remote_path: &str, _version_id: &str) -> Result<Option<String>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("s3 version ETag", self.scheme()))
    }
    async fn s3_get_etag(&self, _remote_path: &str) -> Result<Option<String>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("s3_etag", self.scheme()))
    }
    async fn dav_get_etag(&self, _remote_path: &str) -> Result<(Option<String>, bool), ProtoError> {
        Err(ProtoError::UnsupportedCapability("dav_etag", self.scheme()))
    }
    async fn dav_set_etag_precondition(
        &self,
        _remote_path: &str,
        _precondition: Option<webdav::DavEtagPrecondition>,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("dav_etag", self.scheme()))
    }
    async fn dav_set_property(
        &self,
        _remote_path: &str,
        _name: &str,
        _value: &str,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "dav_property",
            self.scheme(),
        ))
    }
    async fn dav_get_property(
        &self,
        _remote_path: &str,
        _name: &str,
    ) -> Result<Option<String>, ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "dav_property",
            self.scheme(),
        ))
    }
    async fn dav_remove_property(
        &self,
        _remote_path: &str,
        _name: &str,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "dav_property",
            self.scheme(),
        ))
    }
    async fn s3_list_versions(
        &self,
        _remote_path: &str,
    ) -> Result<Vec<s3::S3ObjectVersion>, ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "s3_versions",
            self.scheme(),
        ))
    }
    async fn s3_stat_version(
        &self,
        _remote_path: &str,
        _version_id: &str,
    ) -> Result<Option<FileEntry>, ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "s3_versions",
            self.scheme(),
        ))
    }
    async fn s3_remove_version(
        &self,
        _remote_path: &str,
        _version_id: &str,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "s3_versions",
            self.scheme(),
        ))
    }
    async fn s3_restore_version(
        &self,
        _remote_path: &str,
        _version_id: &str,
    ) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability(
            "s3_versions",
            self.scheme(),
        ))
    }
    async fn close(&self) -> Result<(), ProtoError> {
        Ok(())
    }
    fn ssh_connection(&self) -> Option<&std::sync::Arc<ssh::SshConnection>> {
        None
    }
    /// Authenticated carrier for in-app RDP. A desktop session may use its
    /// configured jump without exposing that jump as its destination SSH shell.
    fn rdp_ssh_connection(&self) -> Option<std::sync::Arc<ssh::SshConnection>> {
        self.ssh_connection().cloned()
    }
    /// The Telnet stream session behind this connection, when the scheme is
    /// Telnet. An SSH terminal asks for `ssh_connection` the same way; a Telnet
    /// terminal has no SSH connection to ask for and asks for this instead.
    fn telnet_session(&self) -> Option<&telnet::TelnetSession> {
        None
    }
    /// Whether the connection this session runs on is gone.
    ///
    /// A session that keeps one connection open answers from that connection's
    /// own state, so a caller can tell a server that is finished from a server
    /// that has not answered yet. A session that is a request per call has no
    /// connection to lose and answers `false`.
    fn connection_lost(&self) -> bool {
        false
    }
    /// Optional non-invasive liveness probe. None means unsupported or busy.
    async fn probe_connection(&self) -> Option<bool> { None }
    fn observed_host_key(&self) -> Option<&str> {
        None
    }
}

/// Standard refusal for a protocol without symlinks: names the capability and
/// the session's own scheme in the `UnsupportedCapability` error.
pub(crate) fn unsupported_symlink(scheme: ProtocolScheme) -> Result<(), ProtoError> {
    Err(ProtoError::UnsupportedCapability("symlink", scheme))
}

/// Convenience helper downloading an entire remote file into memory.
pub async fn download_bytes(
    session: &dyn RemoteSession,
    remote_path: &str,
    opts: TransferRequest,
) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    session.download(remote_path, opts, &mut out, None).await?;
    Ok(out)
}

/// Convenience helper uploading an in-memory byte slice to `remote_path`.
pub async fn upload_bytes(
    session: &dyn RemoteSession,
    remote_path: &str,
    data: &[u8],
    opts: TransferRequest,
) -> Result<u64, ProtoError> {
    let mut cursor = std::io::Cursor::new(data);
    session
        .upload(
            remote_path,
            opts,
            &mut cursor,
            Some(data.len() as u64),
            None,
        )
        .await
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn download_read_reports_stalls_and_errors_without_retrying() {
        let stalled = super::download_read("S3", std::time::Duration::from_millis(10), 123,
            std::future::pending::<Result<(), &str>>()).await.unwrap_err().to_string();
        assert!(stalled.contains("stalled"));
        assert!(stalled.contains("123 bytes"));
        let failed = super::download_read("WebDAV", std::time::Duration::from_secs(1), 42,
            async { Err::<(), _>("connection lost") }).await.unwrap_err().to_string();
        assert!(failed.contains("42 bytes"));
        assert!(failed.contains("connection lost"));
        assert!(super::download_read("S3", std::time::Duration::from_secs(1), 0,
            async { Ok::<_, &str>(7) }).await.unwrap() == 7);
    }
    use super::*;

    fn evaluate_host_key(
        tab_id: u64,
        role: &str,
        host: &str,
        port: u16,
        pinned: Option<&str>,
        observed_fingerprint: &str,
    ) -> Result<(), Result<HostKeyChallenge, ProtoError>> {
        evaluate_host_key_extended(tab_id, role, host, port, pinned, None, "", observed_fingerprint, "")
    }

    #[tokio::test]
    async fn speed_limit_paces_a_single_chunk() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(16);
        limiter.consume(4096).await;
        assert!(start.elapsed() >= Duration::from_millis(225), "the first chunk bypassed throttling");
    }

    #[test]
    fn host_key_policy_rejects_wildcard_and_acceptnew() {
        for forbidden in ["*", "acceptnew", "AcceptNew", "none"] {
            let outcome = evaluate_host_key(
                1,
                "destination",
                "example.com",
                22,
                Some(forbidden),
                "SHA256:abc",
            );
            assert_eq!(
                outcome,
                Err(Err(ProtoError::WeakHostKeyPolicy(forbidden.to_string())))
            );
        }
    }

    #[test]
    fn host_key_policy_distinguishes_tunnel_and_destination_challenges_and_md5() {
        let tunnel = evaluate_host_key(
            7,
            "tunnel",
            "bastion.example.com",
            2222,
            None,
            "SHA256:bastionKey",
        )
        .expect_err("untrusted bastion must challenge")
        .expect("challenge payload");
        assert_eq!(tunnel.role, "tunnel");
        assert_eq!(tunnel.state, "unknown");
        assert_eq!(tunnel.port, 2222);

        let mismatched = evaluate_host_key(
            7,
            "destination",
            "app.internal",
            22,
            Some("SHA256:old"),
            "SHA256:new",
        )
        .expect_err("changed host key must challenge")
        .expect("challenge payload");
        assert_eq!(mismatched.role, "destination");
        assert_eq!(mismatched.state, "changed");

        // MD5 pins still work, and the warning helper reports them.
        let md5_pin = "ssh-ed25519 255 MD5:AA:BB:CC:DD";
        assert!(evaluate_host_key_extended(
            1,
            "destination",
            "legacy.internal",
            22,
            Some(md5_pin),
            None,
            "ssh-ed25519",
            "SHA256:modern",
            "MD5:aa:bb:cc:dd",
        )
        .is_ok());
        assert!(host_key_accepted_by_md5(Some(md5_pin), None, "ssh-ed25519", "SHA256:modern", "MD5:aa:bb:cc:dd"));
        assert!(!host_key_accepted_by_md5(Some(md5_pin), None, "ssh-ed25519", "SHA256:modern", "MD5:11:22:33:44"));
        assert!(!host_key_accepted_by_md5(Some(md5_pin), None, "ssh-rsa", "SHA256:modern", "MD5:aa:bb:cc:dd"));
        assert!(!host_key_accepted_by_md5(Some(md5_pin), None, "ssh-ed25519", "SHA256:modern", ""));
        // A known-hosts MD5 entry is accepted and warned about when no pin is set.
        assert!(evaluate_host_key_extended(
            1,
            "destination",
            "legacy.internal",
            22,
            None,
            Some(md5_pin),
            "ssh-ed25519",
            "SHA256:modern",
            "MD5:aa:bb:cc:dd",
        )
        .is_ok());
        assert!(host_key_accepted_by_md5(None, Some(md5_pin), "ssh-ed25519", "SHA256:modern", "MD5:aa:bb:cc:dd"));
        // A pin decides alone: a matching SHA-256 pin does not warn, even if the known-hosts entry is MD5.
        assert!(!host_key_accepted_by_md5(Some("SHA256:modern"), Some(md5_pin), "ssh-ed25519", "SHA256:modern", "MD5:aa:bb:cc:dd"));
        // An MD5 entry without the prefix is still an MD5 match, so it warns too.
        assert!(host_key_accepted_by_md5(Some("ssh-ed25519 aa:bb:cc:dd"), None, "ssh-ed25519", "SHA256:modern", "MD5:aa:bb:cc:dd"));

        assert!(evaluate_host_key_extended(
            1,
            "destination",
            "legacy.internal",
            22,
            Some("ssh-ed25519 255 aa:bb:cc:dd"),
            None,
            "ssh-ed25519",
            "SHA256:modern",
            "MD5:AA:BB:CC:DD",
        )
        .is_ok());
    }
}

//! Pure-Rust filesystem-backed loopback SSH / SFTP v3 / exec / interactive-shell
//! server (`SftpTestServer`) replacing `source/linux/tests/TestSftpServer.py`
//! and the `paramiko` dependency.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use russh::keys::PublicKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelStream, Pty};
use sshboss_crypto::digests::{compute_digest, DigestAlgorithm};
use sshboss_proto::sftp::{
    SftpPacketReader, SftpPacketWriter, SftpWireAttrs, SSH_FILEXFER_ATTR_ACMODTIME,
    SSH_FILEXFER_ATTR_PERMISSIONS, SSH_FILEXFER_ATTR_SIZE, SSH_FXF_APPEND, SSH_FXF_CREAT,
    SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE, SSH_FXP_ATTRS, SSH_FXP_CLOSE,
    SSH_FXP_DATA, SSH_FXP_EXTENDED, SSH_FXP_EXTENDED_REPLY, SSH_FXP_HANDLE, SSH_FXP_INIT,
    SSH_FXP_LSTAT, SSH_FXP_MKDIR, SSH_FXP_NAME, SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READ,
    SSH_FXP_READDIR, SSH_FXP_READLINK, SSH_FXP_REALPATH, SSH_FXP_REMOVE, SSH_FXP_RENAME,
    SSH_FXP_RMDIR, SSH_FXP_SETSTAT, SSH_FXP_STAT, SSH_FXP_STATUS, SSH_FXP_SYMLINK,
    SSH_FXP_VERSION, SSH_FXP_WRITE, SSH_FX_EOF, SSH_FX_FAILURE, SSH_FX_NO_SUCH_FILE, SSH_FX_OK,
    SSH_FX_OP_UNSUPPORTED, SSH_FX_PERMISSION_DENIED,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

use crate::generate_ed25519_ssh_key;

const USER: &str = "testuser";
const PASSWORD: &str = "testpass";
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_FSETSTAT: u8 = 10;

#[derive(Debug, Clone)]
pub struct SftpServerConfig {
    pub port: u16,
    pub root: PathBuf,
    pub host_seed: u8,
    pub copy_data: bool,
    pub check_file_name: bool,
    pub advertise_gssapi: bool,
    pub read_delay: Duration,
    pub write_delay: Duration,
    pub drop_after_remove: usize,
    pub drop_after_read: usize,
    pub echo_stdout: bool,
}

impl Default for SftpServerConfig {
    fn default() -> Self {
        Self {
            port: 0,
            root: std::env::temp_dir().join("sshboss-sftp-root"),
            host_seed: 0x33,
            copy_data: false,
            check_file_name: false,
            advertise_gssapi: false,
            read_delay: Duration::ZERO,
            write_delay: Duration::ZERO,
            drop_after_remove: 0,
            drop_after_read: 0,
            echo_stdout: false,
        }
    }
}

impl SftpServerConfig {
    pub fn from_env() -> Self {
        let rd = std::env::var("SSHBOSS_TEST_READ_DELAY")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        let wd = std::env::var("SSHBOSS_TEST_WRITE_DELAY")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        Self {
            port: std::env::var("SSHBOSS_TEST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            root: std::env::var_os("SSHBOSS_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::temp_dir().join("sshboss-sftp-root")),
            host_seed: 0x33,
            copy_data: std::env::var("SSHBOSS_TEST_COPY_DATA").as_deref() == Ok("1"),
            check_file_name: std::env::var("SSHBOSS_TEST_CHECK_FILE_NAME").as_deref() == Ok("1"),
            advertise_gssapi: std::env::var("SSHBOSS_TEST_GSSAPI_OFFER").as_deref() == Ok("1")
                || std::env::var("SSHBOSS_TEST_ADVERTISE_GSSAPI").as_deref() == Ok("1"),
            read_delay: if rd > 0.0 {
                Duration::from_secs_f64(rd)
            } else {
                Duration::ZERO
            },
            write_delay: if wd > 0.0 {
                Duration::from_secs_f64(wd)
            } else {
                Duration::ZERO
            },
            drop_after_remove: std::env::var("SSHBOSS_TEST_DROP_AFTER_REMOVE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            drop_after_read: std::env::var("SSHBOSS_TEST_DROP_AFTER_READ")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            echo_stdout: std::env::var_os("SSHBOSS_TEST_EXEC_LOG").is_some_and(|v| !v.is_empty()),
        }
    }
}

struct SftpShared {
    cfg: SftpServerConfig,
    remove_count: AtomicUsize,
    read_count: AtomicUsize,
    report_tx: mpsc::UnboundedSender<String>,
}

impl SftpShared {
    fn emit_exec(&self, cmd: &str) {
        let line = format!("EXEC {cmd}");
        if self.cfg.echo_stdout {
            println!("{line}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        let _ = self.report_tx.send(line);
    }
}

pub struct SftpTestServer {
    port: u16,
    sha256_fingerprint: String,
    md5_fingerprint: String,
    report_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl SftpTestServer {
    pub async fn start(cfg: SftpServerConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build SftpTestServer runtime");
        std::fs::create_dir_all(&cfg.root).expect("create SftpTestServer root");
        let host_key = generate_ed25519_ssh_key(cfg.host_seed, "sshboss-sftp-test-host");
        let sha256_fingerprint = host_key.sha256_fingerprint.clone();
        let md5_fingerprint = host_key.md5_fingerprint.clone();
        let ssh_cfg = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key.private_key],
            nodelay: true,
            ..Default::default()
        });

        let bind_port = cfg.port;
        let (report_tx, report_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(SftpShared {
            cfg,
            remove_count: AtomicUsize::new(0),
            read_count: AtomicUsize::new(0),
            report_tx,
        });
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        rt.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", bind_port))
                .await
                .expect("bind SftpTestServer");
            let port = listener.local_addr().expect("sftp local_addr").port();
            let _ = ready_tx.send(port);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _)) = accepted else { break; };
                        let _ = tcp.set_nodelay(true);
                        let conn_shared = Arc::clone(&shared);
                        let conn_ssh_cfg = Arc::clone(&ssh_cfg);
                        tokio::spawn(async move {
                            let (russh_io, mut bridge_io) = tokio::io::duplex(64 * 1024);
                            let drop_notify = Arc::new(Notify::new());
                            let handler = FsSftpSession {
                                shared: conn_shared,
                                drop_notify: Arc::clone(&drop_notify),
                                channels: Arc::new(Mutex::new(HashMap::new())),
                            };
                            tokio::spawn(async move {
                                if let Ok(running) =
                                    russh::server::run_stream(conn_ssh_cfg, russh_io, handler).await
                                {
                                    let _ = running.await;
                                }
                            });
                            tokio::select! {
                                _ = drop_notify.notified() => {
                                    // Abruptly sever the underlying TCP transport immediately
                                    // without sending SSH channel EOF/CLOSE frames.
                                    drop(tcp);
                                    drop(bridge_io);
                                }
                                _ = tokio::io::copy_bidirectional(&mut tcp, &mut bridge_io) => {}
                            }
                        });
                    }
                }
            }
        });
        let port = ready_rx.await.expect("SftpTestServer ready");

        Self {
            port,
            sha256_fingerprint,
            md5_fingerprint,
            report_rx: tokio::sync::Mutex::new(report_rx),
            shutdown_tx: Some(shutdown_tx),
            rt: Some(rt),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn sha256_fingerprint(&self) -> &str {
        &self.sha256_fingerprint
    }

    pub fn md5_fingerprint(&self) -> &str {
        &self.md5_fingerprint
    }

    pub async fn drain_reports(&self) -> Vec<String> {
        let mut rx = self.report_rx.lock().await;
        let mut out = Vec::new();
        while let Ok(line) = rx.try_recv() {
            out.push(line);
        }
        out
    }

    pub async fn wait_for_report(&self, needle: &str, timeout: Duration) -> Vec<String> {
        let mut rx = self.report_rx.lock().await;
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while seen.len() < 64 {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, rx.recv()).await {
                Ok(Some(line)) => {
                    let hit = line.contains(needle);
                    seen.push(line);
                    if hit {
                        break;
                    }
                }
                _ => break,
            }
        }
        seen
    }
}

impl Drop for SftpTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

struct FsSftpSession {
    shared: Arc<SftpShared>,
    drop_notify: Arc<Notify>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

fn load_authorized_keys(root: &Path) -> Vec<PublicKey> {
    let path = root.join(".ssh").join("authorized_keys");
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| PublicKey::from_openssh(line).ok())
        .collect()
}

impl russh::server::Handler for FsSftpSession {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        if self.shared.cfg.advertise_gssapi {
            let methods = russh::MethodSet::from(
                &[
                    russh::MethodKind::GssapiWithMic,
                    russh::MethodKind::Password,
                    russh::MethodKind::PublicKey,
                ][..],
            );
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == USER && password == PASSWORD {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user != USER {
            return Ok(Auth::reject());
        }
        let authorized = load_authorized_keys(&self.shared.cfg.root);
        if authorized
            .iter()
            .any(|allowed| allowed.key_data() == key.public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let root = self.shared.cfg.root.clone();
        let drop_notify = Arc::clone(&self.drop_notify);
        tokio::spawn(async move {
            serve_test_shell(channel, root, drop_notify).await;
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            if let Some(channel) = self.channels.lock().await.remove(&channel_id) {
                session.channel_success(channel_id)?;
                let shared = Arc::clone(&self.shared);
                let drop_notify = Arc::clone(&self.drop_notify);
                tokio::spawn(async move {
                    let _ = serve_fs_sftp(channel.into_stream(), shared, drop_notify).await;
                });
                return Ok(());
            }
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        let Some(channel) = self.channels.lock().await.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let shared = Arc::clone(&self.shared);
        let drop_notify = Arc::clone(&self.drop_notify);
        tokio::spawn(async move {
            handle_fs_exec(channel, cmd, shared, drop_notify).await;
        });
        Ok(())
    }
}

async fn serve_test_shell(mut channel: Channel<Msg>, root: PathBuf, drop_notify: Arc<Notify>) {
    if channel.data(b"TEST-SHELL> ".as_slice()).await.is_err() {
        return;
    }
    let mut pending = Vec::new();

    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { ref data } => {
                pending.extend_from_slice(data);
                while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
                    let mut line: Vec<u8> = pending.drain(..=nl_pos).collect();
                    while matches!(line.last(), Some(b'\n' | b'\r')) {
                        line.pop();
                    }
                    let command = String::from_utf8_lossy(&line).into_owned();
                    if command == "pwd" {
                        let reply = format!("{}\r\nTEST-SHELL> ", root.to_string_lossy());
                        if channel.data(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    } else if command == "burst" {
                        let out_burst = vec![b'x'; 256 * 1024];
                        let err_burst = vec![b'y'; 128 * 1024];
                        if channel.data(out_burst.as_slice()).await.is_err() {
                            return;
                        }
                        if channel.extended_data(1, err_burst.as_slice()).await.is_err() {
                            return;
                        }
                    } else if command == "truncated-status" {
                        let _ = channel.exit_status(0).await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        drop_notify.notify_one();
                        return;
                    } else if matches!(command.as_str(), "exit" | "exit 0" | "exit 7") {
                        let status = if command == "exit 7" { 7 } else { 0 };
                        let _ = channel.exit_status(status).await;
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        return;
                    } else {
                        let reply = format!("unknown command: {command}\r\nTEST-SHELL> ");
                        if channel.data(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            }
            russh::ChannelMsg::Eof | russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
}

async fn handle_fs_exec(
    mut channel: Channel<Msg>,
    cmd: String,
    shared: Arc<SftpShared>,
    drop_notify: Arc<Notify>,
) {
    shared.emit_exec(&cmd);
    let mut proc = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", &cmd]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", &cmd]);
        c
    };
    proc.current_dir(&shared.cfg.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let Ok(mut child) = proc.spawn() else {
        let _ = channel.extended_data(1, b"spawn failed\n".as_slice()).await;
        let _ = channel.exit_status(127).await;
        let _ = channel.eof().await;
        let _ = channel.close().await;
        return;
    };

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take().expect("stdout piped");
    let mut child_stderr = child.stderr.take().expect("stderr piped");

    let mut out_buf = [0u8; 16 * 1024];
    let mut err_buf = [0u8; 16 * 1024];
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut channel_eof = false;

    // Pump stdin, stdout, and stderr concurrently in real time so interactive
    // protocols over exec channels (`scp -r -f` / `scp -r -t`) never deadlock.
    while !stdout_done || !stderr_done {
        tokio::select! {
            res = child_stdout.read(&mut out_buf), if !stdout_done => {
                match res {
                    Ok(0) | Err(_) => stdout_done = true,
                    Ok(n) => {
                        if channel.data(&out_buf[..n]).await.is_err() {
                            let _ = child.kill().await;
                            return;
                        }
                    }
                }
            }
            res = child_stderr.read(&mut err_buf), if !stderr_done => {
                match res {
                    Ok(0) | Err(_) => stderr_done = true,
                    Ok(n) => {
                        if channel.extended_data(1, &err_buf[..n]).await.is_err() {
                            let _ = child.kill().await;
                            return;
                        }
                    }
                }
            }
            msg = channel.wait(), if !channel_eof => {
                match msg {
                    Some(russh::ChannelMsg::Data { ref data }) => {
                        if let Some(ref mut stdin) = child_stdin {
                            if stdin.write_all(data).await.is_err() || stdin.flush().await.is_err() {
                                child_stdin.take();
                            }
                        }
                    }
                    Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => {
                        channel_eof = true;
                        child_stdin.take();
                    }
                    _ => {}
                }
            }
        }
    }

    drop(child_stdin);
    let status_res = child.wait().await;

    if cmd.contains("SSHBOSS_TEST_TRUNCATE_SHELL_STATUS") {
        drop_notify.notify_one();
        return;
    }

    let code = status_res
        .ok()
        .and_then(|s| s.code())
        .map(|c| c as u32)
        .unwrap_or(1);
    let _ = channel.exit_status(code).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

fn normalize_virtual(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn map_to_fs(root: &Path, raw_path: &str) -> (String, PathBuf) {
    let norm = normalize_virtual(raw_path);
    let mut out = root.to_path_buf();
    for comp in Path::new(norm.trim_start_matches('/')).components() {
        if let Component::Normal(seg) = comp {
            out.push(seg);
        }
    }
    (norm, out)
}

fn io_err_to_sftp_code(e: &std::io::Error) -> u32 {
    match e.kind() {
        std::io::ErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
        std::io::ErrorKind::PermissionDenied => SSH_FX_PERMISSION_DENIED,
        _ => SSH_FX_FAILURE,
    }
}

fn sftp_status_packet(req_id: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut w = SftpPacketWriter::new();
    w.push_u32(code);
    w.push_str(msg);
    w.push_str("en");
    w.into_framed_packet(SSH_FXP_STATUS, Some(req_id))
}

fn metadata_to_wire_attrs(meta: &std::fs::Metadata) -> SftpWireAttrs {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let atime = meta
        .accessed()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(mtime);

    let (uid, gid, permissions) = sshboss_platform::gui_os::metadata_posix_ids_and_mode(meta);

    SftpWireAttrs {
        flags: SSH_FILEXFER_ATTR_SIZE
            | SSH_FILEXFER_ATTR_PERMISSIONS
            | SSH_FILEXFER_ATTR_ACMODTIME,
        size: if meta.is_dir() { 0 } else { meta.len() },
        uid,
        gid,
        permissions,
        atime,
        mtime,
    }
}

fn apply_attrs_to_path(path: &Path, attrs: &SftpWireAttrs) -> std::io::Result<()> {
    if (attrs.flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(attrs.size)?;
    }
    if (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
        sshboss_platform::terminal::set_local_permissions(path, attrs.permissions & 0o7777)
            .map_err(std::io::Error::other)?;
    }
    if (attrs.flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
        sshboss_platform::terminal::set_local_file_times(
            path,
            attrs.atime as i64,
            attrs.mtime as i64,
        )
        .map_err(std::io::Error::other)?;
    }
    Ok(())
}

fn apply_attrs_to_file(file: &File, path_fallback: &Path, attrs: &SftpWireAttrs) -> std::io::Result<()> {
    if (attrs.flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
        file.set_len(attrs.size)?;
    }
    if (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
        sshboss_platform::gui_os::set_file_handle_mode(file, attrs.permissions & 0o7777)?;
    }
    if (attrs.flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
        let times = std::fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(attrs.atime as u64))
            .set_modified(UNIX_EPOCH + Duration::from_secs(attrs.mtime as u64));
        if file.set_times(times).is_err() {
            sshboss_platform::terminal::set_local_file_times(
                path_fallback,
                attrs.atime as i64,
                attrs.mtime as i64,
            )
            .map_err(std::io::Error::other)?;
        }
    }
    Ok(())
}

enum FsHandle {
    File {
        file: File,
        pflags: u32,
        initial_path: PathBuf,
    },
    Dir {
        entries: Vec<(String, SftpWireAttrs)>,
        cursor: usize,
    },
}

async fn serve_fs_sftp(
    mut stream: ChannelStream<Msg>,
    shared: Arc<SftpShared>,
    drop_notify: Arc<Notify>,
) -> std::io::Result<()> {
    let mut handles: HashMap<String, FsHandle> = HashMap::new();
    let mut next_h = 1u64;

    loop {
        let mut len_b = [0u8; 4];
        if stream.read_exact(&mut len_b).await.is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_b) as usize;
        let mut pkt = vec![0u8; len];
        stream.read_exact(&mut pkt).await?;
        if pkt.is_empty() {
            return Ok(());
        }
        let ptype = pkt[0];
        let body = &pkt[1..];

        if ptype == SSH_FXP_INIT {
            let mut w = SftpPacketWriter::new();
            w.push_u32(3);
            w.push_str("posix-rename@openssh.com");
            w.push_str("1");
            if shared.cfg.copy_data {
                w.push_str("copy-data");
                w.push_str("1");
            }
            if shared.cfg.check_file_name {
                w.push_str("check-file-name");
                w.push_str("sha256,sha512,sha1,md5");
            }
            let reply = w.into_framed_packet(SSH_FXP_VERSION, None);
            stream.write_all(&reply).await?;
            stream.flush().await?;
            continue;
        }

        let mut r = SftpPacketReader::new(body);
        let Ok(req_id) = r.read_u32() else {
            return Ok(());
        };

        let response = match ptype {
            SSH_FXP_REALPATH => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let (norm, _) = map_to_fs(&shared.cfg.root, &raw);
                let mut w = SftpPacketWriter::new();
                w.push_u32(1);
                w.push_str(&norm);
                w.push_str(&norm);
                w.push_attrs(&SftpWireAttrs::default());
                w.into_framed_packet(SSH_FXP_NAME, Some(req_id))
            }
            SSH_FXP_STAT | SSH_FXP_LSTAT => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                let meta_res = if ptype == SSH_FXP_STAT {
                    match std::fs::read_link(&fs_path) {
                        Ok(target) if target.is_absolute() => {
                            let (_, jailed) =
                                map_to_fs(&shared.cfg.root, &target.to_string_lossy());
                            std::fs::metadata(jailed)
                        }
                        _ => std::fs::metadata(&fs_path),
                    }
                } else {
                    std::fs::symlink_metadata(&fs_path)
                };
                match meta_res {
                    Ok(meta) => {
                        let mut w = SftpPacketWriter::new();
                        w.push_attrs(&metadata_to_wire_attrs(&meta));
                        w.into_framed_packet(SSH_FXP_ATTRS, Some(req_id))
                    }
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_FSTAT => {
                let hid = r.read_string_lossy().unwrap_or_default();
                match handles.get(&hid) {
                    Some(FsHandle::File { file, .. }) => match file.metadata() {
                        Ok(meta) => {
                            let mut w = SftpPacketWriter::new();
                            w.push_attrs(&metadata_to_wire_attrs(&meta));
                            w.into_framed_packet(SSH_FXP_ATTRS, Some(req_id))
                        }
                        Err(e) => {
                            sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                        }
                    },
                    _ => sftp_status_packet(req_id, SSH_FX_FAILURE, "Invalid file handle"),
                }
            }
            SSH_FXP_SETSTAT => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let attrs = r.read_attrs().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                match apply_attrs_to_path(&fs_path, &attrs) {
                    Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_FSETSTAT => {
                let hid = r.read_string_lossy().unwrap_or_default();
                let attrs = r.read_attrs().unwrap_or_default();
                match handles.get(&hid) {
                    Some(FsHandle::File {
                        file, initial_path, ..
                    }) => match apply_attrs_to_file(file, initial_path, &attrs) {
                        Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                        Err(e) => {
                            sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                        }
                    },
                    _ => sftp_status_packet(req_id, SSH_FX_FAILURE, "Invalid file handle"),
                }
            }
            SSH_FXP_OPENDIR => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                match std::fs::read_dir(&fs_path) {
                    Ok(rd) => {
                        let mut entries: Vec<(String, SftpWireAttrs)> = rd
                            .flatten()
                            .filter_map(|e| {
                                let name = e.file_name().to_string_lossy().into_owned();
                                let meta = std::fs::symlink_metadata(e.path()).ok()?;
                                Some((name, metadata_to_wire_attrs(&meta)))
                            })
                            .collect();
                        entries.sort_by(|a, b| a.0.cmp(&b.0));
                        let hid = format!("d{next_h}");
                        next_h += 1;
                        handles.insert(
                            hid.clone(),
                            FsHandle::Dir {
                                entries,
                                cursor: 0,
                            },
                        );
                        let mut w = SftpPacketWriter::new();
                        w.push_str(&hid);
                        w.into_framed_packet(SSH_FXP_HANDLE, Some(req_id))
                    }
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_READDIR => {
                let hid = r.read_string_lossy().unwrap_or_default();
                match handles.get_mut(&hid) {
                    Some(FsHandle::Dir { entries, cursor }) if *cursor < entries.len() => {
                        let end = (*cursor + 64).min(entries.len());
                        let batch = &entries[*cursor..end];
                        *cursor = end;
                        let mut w = SftpPacketWriter::new();
                        w.push_u32(batch.len() as u32);
                        for (name, attrs) in batch {
                            w.push_str(name);
                            w.push_str(name);
                            w.push_attrs(attrs);
                        }
                        w.into_framed_packet(SSH_FXP_NAME, Some(req_id))
                    }
                    Some(FsHandle::Dir { .. }) => sftp_status_packet(req_id, SSH_FX_EOF, "EOF"),
                    _ => sftp_status_packet(req_id, SSH_FX_FAILURE, "Invalid directory handle"),
                }
            }
            SSH_FXP_OPEN => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let pflags = r.read_u32().unwrap_or(0);
                let attrs = r.read_attrs().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);

                // Refuse opening an existing symlink with CREAT|EXCL even if broken.
                if (pflags & SSH_FXF_CREAT) != 0
                    && (pflags & SSH_FXF_EXCL) != 0
                    && std::fs::symlink_metadata(&fs_path).is_ok()
                {
                    let pkt = sftp_status_packet(req_id, SSH_FX_FAILURE, "File already exists");
                    stream.write_all(&pkt).await?;
                    stream.flush().await?;
                    continue;
                }

                let mut opts = OpenOptions::new();
                let want_read =
                    (pflags & SSH_FXF_READ) != 0 || (pflags & (SSH_FXF_WRITE | SSH_FXF_APPEND)) == 0;
                let want_write = (pflags & (SSH_FXF_WRITE | SSH_FXF_APPEND | SSH_FXF_CREAT | SSH_FXF_TRUNC)) != 0;
                opts.read(want_read);
                opts.write(want_write);
                if (pflags & SSH_FXF_CREAT) != 0 && (pflags & SSH_FXF_EXCL) != 0 {
                    opts.create_new(true);
                } else if (pflags & SSH_FXF_CREAT) != 0 {
                    opts.create(true);
                    if (pflags & SSH_FXF_TRUNC) != 0 {
                        opts.truncate(true);
                    }
                } else if (pflags & SSH_FXF_TRUNC) != 0 {
                    opts.truncate(true);
                }
                if (pflags & SSH_FXF_CREAT) != 0 && (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
                    sshboss_platform::gui_os::set_open_options_mode(
                        &mut opts,
                        attrs.permissions & 0o7777,
                    );
                }

                match opts.open(&fs_path) {
                    Ok(file) => {
                        if (attrs.flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
                            let _ = apply_attrs_to_file(&file, &fs_path, &attrs);
                        }
                        let hid = format!("f{next_h}");
                        next_h += 1;
                        handles.insert(
                            hid.clone(),
                            FsHandle::File {
                                file,
                                pflags,
                                initial_path: fs_path,
                            },
                        );
                        let mut w = SftpPacketWriter::new();
                        w.push_str(&hid);
                        w.into_framed_packet(SSH_FXP_HANDLE, Some(req_id))
                    }
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_READ => {
                let hid = r.read_string_lossy().unwrap_or_default();
                let offset = r.read_u64().unwrap_or(0);
                let max_len = (r.read_u32().unwrap_or(0) as usize).min(256 * 1024);
                if !shared.cfg.read_delay.is_zero() {
                    tokio::time::sleep(shared.cfg.read_delay).await;
                }
                match handles.get_mut(&hid) {
                    Some(FsHandle::File { file, .. }) => {
                        if let Err(e) = file.seek(SeekFrom::Start(offset)) {
                            sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                        } else {
                            let mut buf = vec![0u8; max_len];
                            match file.read(&mut buf) {
                                Ok(0) => sftp_status_packet(req_id, SSH_FX_EOF, "EOF"),
                                Ok(n) => {
                                    if shared.cfg.drop_after_read > 0 {
                                        let count =
                                            shared.read_count.fetch_add(1, Ordering::SeqCst) + 1;
                                        if count == shared.cfg.drop_after_read {
                                            drop_notify.notify_one();
                                            return Ok(());
                                        }
                                    }
                                    let mut w = SftpPacketWriter::new();
                                    w.push_bytes(&buf[..n]);
                                    w.into_framed_packet(SSH_FXP_DATA, Some(req_id))
                                }
                                Err(e) => sftp_status_packet(
                                    req_id,
                                    io_err_to_sftp_code(&e),
                                    &e.to_string(),
                                ),
                            }
                        }
                    }
                    _ => sftp_status_packet(req_id, SSH_FX_FAILURE, "Invalid file handle"),
                }
            }
            SSH_FXP_WRITE => {
                let hid = r.read_string_lossy().unwrap_or_default();
                let offset = r.read_u64().unwrap_or(0);
                let chunk = r.read_bytes().unwrap_or(&[]).to_vec();
                if !shared.cfg.write_delay.is_zero() {
                    tokio::time::sleep(shared.cfg.write_delay).await;
                }
                match handles.get_mut(&hid) {
                    Some(FsHandle::File { file, pflags, .. }) => {
                        let seek_res = if (*pflags & SSH_FXF_APPEND) != 0 {
                            file.seek(SeekFrom::End(0))
                        } else {
                            file.seek(SeekFrom::Start(offset))
                        };
                        match seek_res.and_then(|_| file.write_all(&chunk)).and_then(|_| file.flush()) {
                            Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                            Err(e) => {
                                sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                            }
                        }
                    }
                    _ => sftp_status_packet(req_id, SSH_FX_FAILURE, "Invalid file handle"),
                }
            }
            SSH_FXP_CLOSE => {
                let hid = r.read_string_lossy().unwrap_or_default();
                handles.remove(&hid);
                sftp_status_packet(req_id, SSH_FX_OK, "OK")
            }
            SSH_FXP_MKDIR => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let attrs = r.read_attrs().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                match std::fs::create_dir(&fs_path) {
                    Ok(()) => {
                        if (attrs.flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
                            let _ = sshboss_platform::terminal::set_local_permissions(
                                &fs_path,
                                attrs.permissions & 0o7777,
                            );
                        }
                        sftp_status_packet(req_id, SSH_FX_OK, "OK")
                    }
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_REMOVE | SSH_FXP_RMDIR => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let (norm, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                if norm == "/" {
                    sftp_status_packet(req_id, SSH_FX_PERMISSION_DENIED, "Cannot remove root")
                } else {
                    let res = if ptype == SSH_FXP_REMOVE {
                        std::fs::remove_file(&fs_path)
                    } else {
                        std::fs::remove_dir(&fs_path)
                    };
                    match res {
                        Ok(()) => {
                            if shared.cfg.drop_after_remove > 0 {
                                let count =
                                    shared.remove_count.fetch_add(1, Ordering::SeqCst) + 1;
                                if count == shared.cfg.drop_after_remove {
                                    drop_notify.notify_one();
                                    return Ok(());
                                }
                            }
                            sftp_status_packet(req_id, SSH_FX_OK, "OK")
                        }
                        Err(e) => {
                            sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                        }
                    }
                }
            }
            SSH_FXP_RENAME => {
                let from_raw = r.read_string_lossy().unwrap_or_default();
                let to_raw = r.read_string_lossy().unwrap_or_default();
                let (_, from_fs) = map_to_fs(&shared.cfg.root, &from_raw);
                let (_, to_fs) = map_to_fs(&shared.cfg.root, &to_raw);
                if std::fs::symlink_metadata(&to_fs).is_ok() {
                    sftp_status_packet(req_id, SSH_FX_FAILURE, "Destination exists")
                } else {
                    match std::fs::rename(&from_fs, &to_fs) {
                        Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                        Err(e) => {
                            sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                        }
                    }
                }
            }
            SSH_FXP_READLINK => {
                let raw = r.read_string_lossy().unwrap_or_default();
                let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                match std::fs::read_link(&fs_path) {
                    Ok(target) => {
                        let t_str = target.to_string_lossy().into_owned();
                        let mut w = SftpPacketWriter::new();
                        w.push_u32(1);
                        w.push_str(&t_str);
                        w.push_str(&t_str);
                        w.push_attrs(&SftpWireAttrs::default());
                        w.into_framed_packet(SSH_FXP_NAME, Some(req_id))
                    }
                    Err(e) => sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string()),
                }
            }
            SSH_FXP_SYMLINK => {
                let target = r.read_string_lossy().unwrap_or_default();
                let second = r.read_string_lossy().unwrap_or_default();
                let (_, link_fs) = map_to_fs(&shared.cfg.root, &second);
                match sshboss_platform::gui_os::create_local_symlink(&target, &link_fs) {
                    Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                    Err(e) => sftp_status_packet(req_id, SSH_FX_FAILURE, &e.to_string()),
                }
            }
            SSH_FXP_EXTENDED => {
                let ext = r.read_string_lossy().unwrap_or_default();
                match ext.as_str() {
                    "posix-rename@openssh.com" => {
                        let from_raw = r.read_string_lossy().unwrap_or_default();
                        let to_raw = r.read_string_lossy().unwrap_or_default();
                        let (_, from_fs) = map_to_fs(&shared.cfg.root, &from_raw);
                        let (_, to_fs) = map_to_fs(&shared.cfg.root, &to_raw);
                        match std::fs::rename(&from_fs, &to_fs) {
                            Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                            Err(e) => {
                                sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                            }
                        }
                    }
                    "copy-data" => {
                        if !shared.cfg.copy_data {
                            let pkt = sftp_status_packet(
                                req_id,
                                SSH_FX_OP_UNSUPPORTED,
                                "copy-data is unsupported by this server",
                            );
                            stream.write_all(&pkt).await?;
                            stream.flush().await?;
                            continue;
                        }
                        let src_h = r.read_string_lossy().unwrap_or_default();
                        let src_off = r.read_u64().unwrap_or(0);
                        let src_len = r.read_u64().unwrap_or(0);
                        let dst_h = r.read_string_lossy().unwrap_or_default();
                        let dst_off = r.read_u64().unwrap_or(0);

                        let read_res: std::io::Result<Vec<u8>> = match handles.get_mut(&src_h) {
                            Some(FsHandle::File { file, .. }) => (|| {
                                file.seek(SeekFrom::Start(src_off))?;
                                let mut all = Vec::new();
                                if src_len == 0 {
                                    file.read_to_end(&mut all)?;
                                } else {
                                    let mut limited = file.take(src_len);
                                    limited.read_to_end(&mut all)?;
                                }
                                Ok(all)
                            })(),
                            _ => Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "Invalid source handle",
                            )),
                        };
                        match read_res {
                            Ok(bytes) => match handles.get_mut(&dst_h) {
                                Some(FsHandle::File { file, .. }) => {
                                    match file
                                        .seek(SeekFrom::Start(dst_off))
                                        .and_then(|_| file.write_all(&bytes))
                                        .and_then(|_| file.flush())
                                    {
                                        Ok(()) => sftp_status_packet(req_id, SSH_FX_OK, "OK"),
                                        Err(e) => sftp_status_packet(
                                            req_id,
                                            io_err_to_sftp_code(&e),
                                            &e.to_string(),
                                        ),
                                    }
                                }
                                _ => sftp_status_packet(
                                    req_id,
                                    SSH_FX_FAILURE,
                                    "Invalid destination handle",
                                ),
                            },
                            Err(e) => {
                                sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                            }
                        }
                    }
                    "check-file-name" => {
                        if !shared.cfg.check_file_name {
                            let pkt = sftp_status_packet(
                                req_id,
                                SSH_FX_OP_UNSUPPORTED,
                                "check-file-name is unsupported by this server",
                            );
                            stream.write_all(&pkt).await?;
                            stream.flush().await?;
                            continue;
                        }
                        let raw = r.read_string_lossy().unwrap_or_default();
                        let alg_list = r.read_string_lossy().unwrap_or_default();
                        let first_alg = alg_list.split(',').next().unwrap_or("sha256");
                        let parsed_alg =
                            DigestAlgorithm::parse(first_alg).unwrap_or(DigestAlgorithm::Sha256);
                        let (_, fs_path) = map_to_fs(&shared.cfg.root, &raw);
                        match std::fs::read(&fs_path) {
                            Ok(bytes) => {
                                let digest = compute_digest(parsed_alg, &bytes);
                                let mut w = SftpPacketWriter::new();
                                w.push_str(parsed_alg.canonical_name());
                                w.push_u32(0);
                                w.push_bytes(&digest);
                                w.into_framed_packet(SSH_FXP_EXTENDED_REPLY, Some(req_id))
                            }
                            Err(e) => {
                                sftp_status_packet(req_id, io_err_to_sftp_code(&e), &e.to_string())
                            }
                        }
                    }
                    _ => sftp_status_packet(req_id, SSH_FX_OP_UNSUPPORTED, "Unsupported"),
                }
            }
            _ => sftp_status_packet(req_id, SSH_FX_OP_UNSUPPORTED, "Unsupported"),
        };

        stream.write_all(&response).await?;
        stream.flush().await?;
    }
}

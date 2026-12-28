//! X2Go sound and folder sharing over the session's existing SSH connection.
//!
//! Both features ride the same reverse-forward (`tcpip-forward`) mechanism
//! the X2Go server expects from its clients:
//!
//! - **Sound**: the server's PulseAudio `module-esound-sink` connects to
//!   `127.0.0.1:<sound_port>` on the server and speaks the ESD (EsounD)
//!   wire protocol. We register a reverse forward for that port and answer
//!   as an ESD server, playing the PCM through CPAL (a discarding sink on
//!   Android, where native audio is unavailable).
//! - **Folder sharing**: `x2gomountdirs` on the server runs `sshfs` against
//!   a client-side SSH endpoint. We generate a per-session keypair, start a
//!   throwaway embedded SSH/SFTP server on loopback confined to exactly the
//!   shared directories, register a reverse forward to it, upload the key
//!   the way `x2gomountdirs` expects (private key, the
//!   `----BEGIN RSA IDENTITY----` marker, then our embedded server's host
//!   public key), and run the mount command. A forwarded channel is only
//!   delivered to a listener registered for the exact bound port, so
//!   unsolicited streams cannot reach these handlers.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::{Algorithm, LineEnding};
use russh::keys::PrivateKey;
use russh::server::{
    Auth, ChannelId, Config as ServerConfig, Msg as ServerMsg, Server as _, Session as ServerSession,
    VerifiedPublicKey,
};
use russh::{Channel as RusshChannel, ChannelStream};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ssh::SshConnection;
use crate::ProtoError;

/// Hard cap on simultaneously shared folders in one X2Go session.
const MAX_SHARED_DIRS: usize = 8;
/// Cap on one SFTP read/write request against the embedded server.
const MAX_SFTP_CHUNK: usize = 256 * 1024;
/// The marker `x2gomountdirs` splits the uploaded key file on. The text
/// after it becomes the `[127.0.0.1]:<port> <host-key>` known-hosts line
/// `sshfs` verifies our embedded server against; the text before it is the
/// client identity key. It must not be followed by a newline (the upstream
/// client writes the host-key line directly after the marker).
const RSA_IDENTITY_MARKER: &str = "----BEGIN RSA IDENTITY----";

type ForwardReceiver = tokio::sync::mpsc::UnboundedReceiver<ChannelStream<russh::client::Msg>>;

/// Outcome of starting one X2Go session's sound/folder sharing: the live
/// session to keep for cleanup plus human-readable notes for anything that
/// could not be set up (the desktop itself still opens).
pub struct X2GoShareStart {
    pub session: X2GoShareSession,
    pub sound_active: bool,
    pub shared_dirs: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Live sound/folder-sharing state for one X2Go session. [`close`](Self::close)
/// unmounts the shared folders, cancels the reverse forwards, and shuts the
/// embedded folder server down; call it when the viewer finishes.
pub struct X2GoShareSession {
    forwards: Vec<u32>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    sftp_server: Option<EmbeddedSftpServer>,
    session_id: String,
    mounted_dirs: Vec<String>,
}

impl X2GoShareSession {
    /// Whether anything is actually live (a forward or the embedded server).
    pub fn is_active(&self) -> bool {
        !self.forwards.is_empty() || self.sftp_server.is_some()
    }

    /// Tears the sharing down: unmount first (while the embedded server is
    /// still reachable), then cancel the forwards and stop the listeners.
    /// Every step is best-effort; failures are ignored because the SSH
    /// connection and the remote session are usually already going away.
    pub async fn close(mut self, ssh: &SshConnection) {
        for dir in &self.mounted_dirs {
            let command = unmount_command(&self.session_id, dir);
            let _ = ssh
                .exec_command_bounded(&command, Duration::from_secs(15), 8192)
                .await;
        }
        for port in self.forwards.drain(..) {
            ssh.unregister_forwarded_listener(port);
            let _ = ssh.cancel_tcpip_forward("127.0.0.1", port).await;
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(mut server) = self.sftp_server.take() {
            server.shutdown();
        }
    }
}

impl Drop for X2GoShareSession {
    fn drop(&mut self) {
        // Synchronous backstop for paths that cannot await `close` (tab
        // teardown drops the viewer the same way): stop listening tasks and
        // the embedded server now. Forward cancels and unmounts are async
        // and are skipped here; the connection is going away on those paths.
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(mut server) = self.sftp_server.take() {
            server.shutdown();
        }
    }
}

/// Starts X2Go sound (when `sound_port` is non-zero) and folder sharing for
/// `share_dirs` on an already-started agent session. Failures degrade to
/// entries in `warnings` rather than failing the desktop open.
pub async fn start_x2go_shares(
    ssh: &SshConnection,
    session_id: &str,
    sound_port: u16,
    share_dirs: &[PathBuf],
) -> X2GoShareStart {
    let mut session = X2GoShareSession {
        forwards: Vec::new(),
        tasks: Vec::new(),
        sftp_server: None,
        session_id: session_id.to_string(),
        mounted_dirs: Vec::new(),
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut sound_active = false;
    let mut shared_dirs: Vec<PathBuf> = Vec::new();

    if sound_port != 0 {
        match start_sound_forward(ssh, u32::from(sound_port), &mut session).await {
            Ok(()) => sound_active = true,
            Err(error) => warnings.push(format!("X2Go sound is unavailable: {error}")),
        }
    }

    if !share_dirs.is_empty() {
        match start_folder_sharing(ssh, session_id, share_dirs, local_user_name(), &mut session).await {
            Ok(dirs) => shared_dirs = dirs,
            Err(error) => warnings.push(format!("X2Go folder sharing is unavailable: {error}")),
        }
    }

    X2GoShareStart {
        session,
        sound_active,
        shared_dirs,
        warnings,
    }
}

/// The local login name `sshfs` will present to the embedded server (and
/// the `x2gomountdirs` user argument, mirroring the upstream client, which
/// passes its own `$USER`). The embedded server ignores the name; it only
/// needs to be a safe shell token, so anything unusable falls back to
/// `user`.
pub fn local_user_name() -> String {
    for var in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(value) = std::env::var(var) {
            let value = value.trim();
            if valid_login_name(value) {
                return value.to_string();
            }
        }
    }
    "user".to_string()
}

/// Whether `name` is safe to embed unquoted as a login name: the usual
/// `[A-Za-z0-9._-]` set, never starting with `-` (option injection).
fn valid_login_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Requests a reverse forward and returns the bound port plus the receiver
/// for arriving streams. The listener is registered before the request when
/// the port is known up front, so a connection racing the setup is queued
/// instead of refused.
async fn open_forward(
    ssh: &SshConnection,
    requested_port: u32,
) -> Result<(u32, ForwardReceiver), ProtoError> {
    if requested_port != 0 {
        let receiver = ssh.register_forwarded_listener(requested_port);
        match ssh.tcpip_forward("127.0.0.1", requested_port).await {
            Ok(bound) => Ok((bound, receiver)),
            Err(error) => {
                ssh.unregister_forwarded_listener(requested_port);
                Err(error)
            }
        }
    } else {
        let bound = ssh.tcpip_forward("127.0.0.1", 0).await?;
        Ok((bound, ssh.register_forwarded_listener(bound)))
    }
}

async fn start_sound_forward(
    ssh: &SshConnection,
    sound_port: u32,
    session: &mut X2GoShareSession,
) -> Result<(), ProtoError> {
    let (bound_port, mut receiver) = open_forward(ssh, sound_port).await?;
    session.forwards.push(bound_port);
    let player = Arc::new(EsdPlayer::new());
    let task = tokio::spawn(async move {
        while let Some(stream) = receiver.recv().await {
            let player = Arc::clone(&player);
            tokio::spawn(async move {
                serve_esd_stream(stream, player).await;
            });
        }
    });
    session.tasks.push(task);
    Ok(())
}

/// Sets up the folder-sharing direction: embedded SFTP server, reverse
/// forward to it, key upload, and the `x2gomountdirs` run. On any failure
/// the partially started pieces are torn down before returning the error,
/// except the session's sound forward, which is independent.
async fn start_folder_sharing(
    ssh: &SshConnection,
    session_id: &str,
    share_dirs: &[PathBuf],
    local_user: &str,
    session: &mut X2GoShareSession,
) -> Result<Vec<PathBuf>, ProtoError> {
    crate::x2go_control::validate_session_id(session_id)
        .map_err(|error| ProtoError::Transport(error.to_string()))?;
    if !valid_login_name(local_user) {
        return Err(ProtoError::Transport(format!(
            "local user name '{local_user}' cannot be used for X2Go folder sharing"
        )));
    }

    // Keep only existing directories the mount protocol can represent: the
    // colon-joined dirlist cannot carry ':' inside a path, and the server
    // side has no use for files.
    let mut roots: Vec<(PathBuf, String)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for dir in share_dirs.iter().take(MAX_SHARED_DIRS) {
        let entry = root_remote_string(dir);
        if dir.to_string_lossy().contains(':') && !entry.starts_with("/cygdrive/") {
            skipped.push(format!("{} (paths containing ':' cannot be shared)", dir.display()));
            continue;
        }
        match std::fs::metadata(dir) {
            Ok(metadata) if metadata.is_dir() => roots.push((dir.clone(), entry)),
            Ok(_) => skipped.push(format!("{} (not a directory)", dir.display())),
            Err(_) => skipped.push(format!("{} (does not exist)", dir.display())),
        }
    }
    if !skipped.is_empty() {
        tracing::warn!("X2Go folder sharing skipped: {}", skipped.join("; "));
    }
    if roots.is_empty() {
        return Err(ProtoError::Transport("no shareable local directories".to_string()));
    }

    let client_key = generate_ed25519_keypair()?;
    let host_key = generate_ed25519_keypair()?;
    let keyfile = build_fs_keyfile(&client_key.private_pem, &host_key.public_openssh);
    let mut server = EmbeddedSftpServer::start(roots.clone(), client_key.public_key.clone(), host_key.private_key)
        .await?;
    let local_port = server.port();

    let (bound_port, mut receiver) = match open_forward(ssh, 0).await {
        Ok(pair) => pair,
        Err(error) => {
            server.shutdown();
            return Err(error);
        }
    };
    session.forwards.push(bound_port);
    let proxy_task = tokio::spawn(async move {
        while let Some(stream) = receiver.recv().await {
            tokio::spawn(async move {
                match tokio::net::TcpStream::connect(("127.0.0.1", local_port)).await {
                    Ok(mut tcp) => {
                        let mut stream = Box::pin(stream);
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                    }
                    Err(_) => {}
                }
            });
        }
    });
    session.tasks.push(proxy_task);
    session.sftp_server = Some(server);

    // The server-side login name locates the uploaded key (`~<user>/...`)
    // and is what `x2gomountdirs` checks the mount directories against.
    let server_user = match remote_user_name(ssh).await {
        Ok(user) => user,
        Err(error) => {
            teardown_folder_sharing(ssh, session).await;
            return Err(error);
        }
    };
    let key_name = format!("sshboss-{session_id}-id_ed25519");
    let upload_command = format!(
        "umask 077 && mkdir -p ~/.x2go/ssh && cat > {}",
        shell_quote(&format!("~/.x2go/ssh/{key_name}"))
    );
    match ssh
        .exec_command_with_stdin(&upload_command, keyfile.as_bytes(), Duration::from_secs(15), 8192)
        .await
    {
        Ok(out) if out.exit_code == Some(0) => {}
        Ok(out) => {
            teardown_folder_sharing(ssh, session).await;
            return Err(ProtoError::Transport(format!(
                "uploading the X2Go folder-sharing key failed (exit status {:?}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Err(error) => {
            teardown_folder_sharing(ssh, session).await;
            return Err(error);
        }
    }

    let dst_key = format!("~{server_user}/.x2go/ssh/{key_name}");
    let dirlist: Vec<String> = roots.iter().map(|(_, entry)| entry.clone()).collect();
    let command = mount_command(session_id, local_user, &dst_key, &dirlist, bound_port);
    match ssh.exec_command_bounded(&command, Duration::from_secs(75), 65536).await {
        Ok(out) if out.exit_code == Some(0) && !mount_output_reports_failure(&out) => {
            session.mounted_dirs = dirlist;
            Ok(roots.into_iter().map(|(path, _)| path).collect())
        }
        Ok(out) => {
            teardown_folder_sharing(ssh, session).await;
            Err(ProtoError::Transport(format!(
                "x2gomountdirs failed (exit status {:?}): {}",
                out.exit_code,
                first_line(&String::from_utf8_lossy(&out.stderr))
            )))
        }
        Err(error) => {
            teardown_folder_sharing(ssh, session).await;
            Err(error)
        }
    }
}

/// Undoes a half-started folder-sharing setup (forward, proxy task, embedded
/// server) without touching the session's sound forward. The mounted-dirs
/// list is only populated after a successful mount, which is the path that
/// does not call this.
async fn teardown_folder_sharing(ssh: &SshConnection, session: &mut X2GoShareSession) {
    if let Some(server) = &mut session.sftp_server {
        server.shutdown();
    }
    session.sftp_server = None;
    // The folder forward is the most recently added one; sound (if any) was
    // registered first and must survive.
    if let Some(port) = session.forwards.pop() {
        ssh.unregister_forwarded_listener(port);
        let _ = ssh.cancel_tcpip_forward("127.0.0.1", port).await;
    }
    if let Some(task) = session.tasks.pop() {
        task.abort();
    }
}

async fn remote_user_name(ssh: &SshConnection) -> Result<String, ProtoError> {
    let out = ssh
        .exec_command_bounded("id -un", Duration::from_secs(10), 4096)
        .await?;
    if out.exit_code != Some(0) {
        return Err(ProtoError::Transport(format!(
            "could not determine the server user name (exit status {:?})",
            out.exit_code
        )));
    }
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if valid_login_name(&name) {
        Ok(name)
    } else {
        Err(ProtoError::Transport(format!(
            "server user name '{name}' cannot be used for X2Go folder sharing"
        )))
    }
}

/// The `x2gomountdirs` invocation, mirroring the upstream client: type
/// `dir`, session id, local user, server-side key path, then the
/// colon-joined directory list with the reverse port token appended.
fn mount_command(
    session_id: &str,
    local_user: &str,
    dst_key: &str,
    dirs: &[String],
    reverse_port: u32,
) -> String {
    let mut dirlist = dirs.join(":");
    dirlist.push_str(&format!("__REVERSESSH_PORT__{reverse_port}"));
    format!(
        "export HOSTNAME && x2gomountdirs dir {} {} {} {}",
        shell_quote(session_id),
        shell_quote(local_user),
        shell_quote(dst_key),
        shell_quote(&dirlist)
    )
}

/// The per-directory unmount invocation used by the upstream client.
fn unmount_command(session_id: &str, dir: &str) -> String {
    format!(
        "export HOSTNAME && x2goumount_session {} {}",
        shell_quote(session_id),
        shell_quote(dir)
    )
}

/// Single-quotes a value for a POSIX shell command line.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn mount_output_reports_failure(out: &crate::ssh::ExecOutput) -> bool {
    // `x2gomountdirs` reports per-directory failures on stderr (its stdout
    // carries a "dirs:..." listing that may legitimately contain the word
    // in a path name) and still exits 0, so stderr is the reliable signal.
    String::from_utf8_lossy(&out.stderr).contains("failed")
}

fn first_line(text: &str) -> String {
    text.lines().find(|line| !line.trim().is_empty()).unwrap_or("").trim().to_string()
}

/// A generated Ed25519 keypair: the OpenSSH PEM for upload to the server
/// and the public halves for the embedded server's authorization and
/// host-key identity.
struct GeneratedKeypair {
    private_key: PrivateKey,
    private_pem: String,
    public_key: russh::keys::PublicKey,
    public_openssh: String,
}

fn generate_ed25519_keypair() -> Result<GeneratedKeypair, ProtoError> {
    let mut rng = rand::rng();
    let private_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .map_err(|e| ProtoError::Transport(format!("generating an X2Go sharing key failed: {e}")))?;
    let private_pem = private_key
        .to_openssh(LineEnding::Unix)
        .map_err(|e| ProtoError::Transport(format!("encoding an X2Go sharing key failed: {e}")))?
        .to_string();
    let public_key = private_key.public_key().clone();
    let public_openssh = public_key
        .to_openssh()
        .map_err(|e| ProtoError::Transport(format!("encoding an X2Go sharing key failed: {e}")))?;
    Ok(GeneratedKeypair {
        private_key,
        private_pem,
        public_key,
        public_openssh,
    })
}

/// Builds the key file `x2gomountdirs` expects: the client private key,
/// the marker with the host-key line written directly after it (no
/// newline), exactly like the upstream client's `createRSAKey`.
fn build_fs_keyfile(private_pem: &str, host_public_openssh: &str) -> String {
    let pem = private_pem.trim_end();
    let host_line = host_public_openssh.trim();
    format!("{pem}\n{RSA_IDENTITY_MARKER}{host_line}\n")
}

/// The string form of a shared root as it appears in the mount dirlist and
/// in SFTP requests from `sshfs`: slash-separated, normalized, with a
/// Windows drive prefix rewritten to the `/cygdrive/<letter>/` form the
/// upstream client uses (the dirlist separator ':' cannot appear).
fn root_remote_string(path: &Path) -> String {
    let display = path.to_string_lossy().replace('\\', "/");
    let display = windows_drive_to_cygwin(&display);
    normalize_remote_path(&display)
}

fn windows_drive_to_cygwin(display: &str) -> String {
    let bytes = display.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
    {
        format!("/cygdrive/{}{}", (bytes[0] as char).to_ascii_lowercase(), &display[2..])
    } else {
        display.to_string()
    }
}

/// Lexically normalizes a slash-separated remote path: collapses duplicate
/// separators and `.` segments and resolves `..` without ever escaping the
/// leading `/`.
fn normalize_remote_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// One shared root: the local path plus its remote string form.
#[derive(Clone)]
struct SharedRoot {
    local: PathBuf,
    remote: String,
}

impl SharedRoot {
    /// Maps an already-normalized remote path under this root to the local
    /// path, returning the canonical remote string as well.
    fn resolve(&self, normalized: &str) -> Option<(PathBuf, String)> {
        if normalized == self.remote {
            return Some((self.local.clone(), normalized.to_string()));
        }
        let rest = normalized.strip_prefix(&self.remote)?.strip_prefix('/')?;
        let mut local = self.local.clone();
        for segment in rest.split('/').filter(|s| !s.is_empty()) {
            local.push(segment);
        }
        Some((local, normalized.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Embedded SSH/SFTP server for folder sharing
// ---------------------------------------------------------------------------

struct EmbeddedSftpServer {
    port: u16,
    handle: russh::server::RunningServerHandle,
    task: tokio::task::JoinHandle<()>,
}

impl EmbeddedSftpServer {
    fn port(&self) -> u16 {
        self.port
    }

    fn shutdown(&mut self) {
        self.handle.shutdown("SSHBoss X2Go folder sharing closed".to_string());
        self.task.abort();
    }

    async fn start(
        roots: Vec<(PathBuf, String)>,
        authorized: russh::keys::PublicKey,
        host_key: PrivateKey,
    ) -> Result<Self, ProtoError> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| ProtoError::Transport(format!("starting the X2Go folder server failed: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| ProtoError::Transport(format!("starting the X2Go folder server failed: {e}")))?
            .port();
        let accepted_roots: Vec<SharedRoot> = roots
            .into_iter()
            .map(|(local, remote)| SharedRoot { local, remote })
            .collect();
        let mut config = ServerConfig::default();
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.auth_rejection_time = Duration::ZERO;
        config.keys = vec![host_key];
        let mut server = FsServer {
            roots: accepted_roots,
            authorized,
        };
        let mut running = server.run_on_socket(Arc::new(config), &listener);
        let handle = running.handle();
        let task = tokio::spawn(async move {
            let _ = running.await;
        });
        Ok(Self { port, handle, task })
    }
}

impl Drop for EmbeddedSftpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct FsServer {
    roots: Vec<SharedRoot>,
    authorized: russh::keys::PublicKey,
}

impl russh::server::Server for FsServer {
    type Handler = FsSession;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
        FsSession {
            channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            roots: self.roots.clone(),
            authorized: self.authorized.clone(),
        }
    }
}

struct FsSession {
    channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, RusshChannel<ServerMsg>>>>,
    roots: Vec<SharedRoot>,
    authorized: russh::keys::PublicKey,
}

impl russh::server::Handler for FsSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        // Compare key data only: `sshfs` derives the offered key from the
        // identity file, whose comment field need not match ours.
        if key.public_key.key_data() == self.authorized.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject)
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: RusshChannel<ServerMsg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            let channel = {
                let mut channels = self.channels.lock().await;
                channels.remove(&channel_id)
            };
            match channel {
                Some(channel) => {
                    let handler = FsSftpHandler::new(self.roots.clone());
                    session.channel_success(channel_id)?;
                    russh_sftp::server::run(channel.into_stream(), handler).await;
                }
                None => session.channel_failure(channel_id)?,
            }
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

/// Filesystem-backed SFTP handler confined to the shared roots. `sshfs`
/// sends full remote paths (its mount source prefix plus the FUSE path),
/// so a request is served only when its normalized form falls under a
/// shared root; a mount-root-relative request is also tolerated when
/// exactly one root exists. Anything else is refused.
struct FsSftpHandler {
    roots: Vec<SharedRoot>,
    files: HashMap<String, std::fs::File>,
    dirs: HashMap<String, VecDeque<File>>,
    next_handle: u64,
}

impl FsSftpHandler {
    fn new(roots: Vec<SharedRoot>) -> Self {
        Self {
            roots,
            files: HashMap::new(),
            dirs: HashMap::new(),
            next_handle: 0,
        }
    }

    fn fresh_handle(&mut self) -> String {
        self.next_handle += 1;
        format!("h{}", self.next_handle)
    }

    /// Resolves a requested remote path to a local path plus its canonical
    /// remote string (for `realpath` replies).
    fn resolve(&self, requested: &str) -> Result<(PathBuf, String), StatusCode> {
        let normalized = normalize_remote_path(requested);
        for root in &self.roots {
            if let Some(pair) = root.resolve(&normalized) {
                return Ok(pair);
            }
        }
        if self.roots.len() == 1 {
            let root = &self.roots[0];
            let mut local = root.local.clone();
            for segment in normalized.split('/').filter(|s| !s.is_empty()) {
                local.push(segment);
            }
            let canonical = if normalized == "/" {
                root.remote.clone()
            } else {
                format!("{}{}", root.remote, normalized)
            };
            return Ok((local, canonical));
        }
        Err(StatusCode::NoSuchFile)
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn io_status_code(error: &io::Error) -> StatusCode {
    match error.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        io::ErrorKind::AlreadyExists => StatusCode::Failure,
        _ => StatusCode::Failure,
    }
}

fn attrs_from_metadata(metadata: &std::fs::Metadata) -> FileAttributes {
    let permissions = file_permissions(metadata);
    let (uid, gid) = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            (Some(metadata.uid()), Some(metadata.gid()))
        }
        #[cfg(not(unix))]
        {
            (None, None)
        }
    };
    FileAttributes {
        size: Some(metadata.len()),
        uid,
        user: None,
        gid,
        group: None,
        permissions: Some(permissions),
        atime: system_time_secs(metadata.accessed().ok()),
        mtime: system_time_secs(metadata.modified().ok()),
    }
}

fn file_permissions(metadata: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mode()
    }
    #[cfg(not(unix))]
    {
        if metadata.is_dir() {
            0o40755
        } else if metadata.file_type().is_symlink() {
            0o120777
        } else {
            0o100644
        }
    }
}

fn system_time_secs(time: Option<std::time::SystemTime>) -> Option<u32> {
    time.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

impl russh_sftp::server::Handler for FsSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let (local, _) = self.resolve(&filename)?;
        let mut options: std::fs::OpenOptions = pflags.into();
        let file = options.open(&local).map_err(|e| io_status_code(&e))?;
        let handle = self.fresh_handle();
        self.files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        use std::io::{Read, Seek, SeekFrom};
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let mut file_ref = file;
        file_ref
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io_status_code(&e))?;
        let want = (len as usize).min(MAX_SFTP_CHUNK);
        let mut buffer = vec![0u8; want];
        let read = file_ref.read(&mut buffer).map_err(|e| io_status_code(&e))?;
        if read == 0 {
            return Err(StatusCode::Eof);
        }
        buffer.truncate(read);
        Ok(Data { id, data: buffer })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        use std::io::{Seek, SeekFrom, Write};
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let mut file_ref = file;
        file_ref
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io_status_code(&e))?;
        file_ref
            .write_all(&data)
            .map_err(|e| io_status_code(&e))?;
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.files.remove(&handle);
        self.dirs.remove(&handle);
        Ok(ok_status(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        let metadata = std::fs::symlink_metadata(&local).map_err(|e| io_status_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_from_metadata(&metadata),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        let metadata = std::fs::metadata(&local).map_err(|e| io_status_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_from_metadata(&metadata),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let metadata = file.metadata().map_err(|e| io_status_code(&e))?;
        Ok(Attrs {
            id,
            attrs: attrs_from_metadata(&metadata),
        })
    }

    async fn setstat(&mut self, id: u32, path: String, attrs: FileAttributes) -> Result<Status, Self::Error> {
        // Best effort: truncation is the one `sshfs` operation with a local
        // effect it cannot proceed without; times/ownership/permissions are
        // accepted and ignored rather than failing the mount.
        if let Some(size) = attrs.size {
            let (local, _) = self.resolve(&path)?;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&local)
                .map_err(|e| io_status_code(&e))?;
            file.set_len(size).map_err(|e| io_status_code(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(&mut self, id: u32, handle: String, attrs: FileAttributes) -> Result<Status, Self::Error> {
        if let Some(size) = attrs.size {
            let file = self.files.get(&handle).ok_or(StatusCode::Failure)?;
            file.set_len(size).map_err(|e| io_status_code(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        let reader = std::fs::read_dir(&local).map_err(|e| io_status_code(&e))?;
        let mut entries: VecDeque<File> = VecDeque::new();
        for entry in reader {
            let entry = entry.map_err(|e| io_status_code(&e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let metadata = entry.metadata().map_err(|e| io_status_code(&e))?;
            entries.push_back(File::new(name, attrs_from_metadata(&metadata)));
        }
        let handle = self.fresh_handle();
        self.dirs.insert(handle.clone(), entries);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        match self.dirs.get_mut(&handle) {
            Some(entries) if !entries.is_empty() => {
                let files: Vec<File> = entries.drain(..).collect();
                Ok(Name { id, files })
            }
            Some(_) => Err(StatusCode::Eof),
            None => Err(StatusCode::Failure),
        }
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve(&filename)?;
        std::fs::remove_file(&local).map_err(|e| io_status_code(&e))?;
        Ok(ok_status(id))
    }

    async fn mkdir(&mut self, id: u32, path: String, _attrs: FileAttributes) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        std::fs::create_dir(&local).map_err(|e| io_status_code(&e))?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        std::fs::remove_dir(&local).map_err(|e| io_status_code(&e))?;
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (_, canonical) = self.resolve(&path)?;
        Ok(Name {
            id,
            files: vec![File::dummy(canonical)],
        })
    }

    async fn rename(&mut self, id: u32, oldpath: String, newpath: String) -> Result<Status, Self::Error> {
        let (old_local, _) = self.resolve(&oldpath)?;
        let (new_local, _) = self.resolve(&newpath)?;
        std::fs::rename(&old_local, &new_local).map_err(|e| io_status_code(&e))?;
        Ok(ok_status(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (local, _) = self.resolve(&path)?;
        let target = std::fs::read_link(&local).map_err(|e| io_status_code(&e))?;
        Ok(Name {
            id,
            files: vec![File::dummy(target.to_string_lossy().into_owned())],
        })
    }

    async fn symlink(&mut self, id: u32, linkpath: String, targetpath: String) -> Result<Status, Self::Error> {
        #[cfg(unix)]
        {
            let (local, _) = self.resolve(&linkpath)?;
            std::os::unix::fs::symlink(&targetpath, &local).map_err(|e| io_status_code(&e))?;
            Ok(ok_status(id))
        }
        #[cfg(not(unix))]
        {
            let _ = (id, linkpath, targetpath);
            Err(StatusCode::OpUnsupported)
        }
    }
}

// ---------------------------------------------------------------------------
// ESD (EsounD) sound sink
// ---------------------------------------------------------------------------
//
// Wire notes (PulseAudio `protocol-esound.c` / `esound.h`):
// - Request ids are i32 in the client's byte order. The connect request
//   (id 0) is endian-invariant; its payload carries the 16-byte key and
//   the 4-byte endian key ('ENDN' in client order) which fixes the byte
//   order for everything after. The connect reply is written in *server*
//   native order by design (a long-standing ESD quirk both PulseAudio and
//   the esound daemon share); on the little-endian hosts this runs on it
//   reads back as 1 either way.
// - Stream play (3): i32 format, i32 rate, name[128], then raw PCM until
//   EOF. Format flags: bit0 = 16-bit samples (else 8-bit unsigned),
//   0x10 = mono, 0x20 = stereo.
// - Server info (16): i32 payload ignored; replies 0 (success), rate,
//   format in client order. Get latency (23): no payload; replies the
//   queued latency in samples at a 44100 unit, in client order.

const ESD_KEY_LEN: usize = 16;
const ESD_NAME_MAX: usize = 128;
/// The endian key as an integer ('ENDN' = 0x454E444E). The client writes it
/// in its own byte order; read back in server-native order it matches this
/// constant when both sides share a byte order (PA's exact comparison).
const ESD_ENDIAN_KEY: u32 = 0x454E_444E;
const ESD_SWAP_ENDIAN_KEY: u32 = 0x4E44_4E45;

const ESD_CONNECT: i32 = 0;
const ESD_STREAM_PLAY: i32 = 3;
const ESD_STREAM_RECORD: i32 = 4;
const ESD_STREAM_MONITOR: i32 = 5;
const ESD_STANDBY: i32 = 12;
const ESD_RESUME: i32 = 13;
const ESD_INFO_SERVER: i32 = 16;
const ESD_GET_LATENCY: i32 = 23;

const ESD_BITS16: i32 = 0x0001;
const ESD_MONO: i32 = 0x0010;
const ESD_STEREO: i32 = 0x0020;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EsdFormat {
    bits16: bool,
    channels: u16,
    rate: u32,
}

impl EsdFormat {
    fn from_wire(format: i32, rate: i32) -> Option<Self> {
        if !(1..=768_000).contains(&rate) {
            return None;
        }
        let channels = match format & 0xF0 {
            ESD_MONO => 1,
            ESD_STEREO => 2,
            _ => return None,
        };
        Some(Self {
            bits16: format & ESD_BITS16 != 0,
            channels,
            rate: rate as u32,
        })
    }

    fn frame_bytes(&self) -> usize {
        usize::from(self.channels) * if self.bits16 { 2 } else { 1 }
    }
}

fn read_client_i32(bytes: [u8; 4], swap: bool) -> i32 {
    if swap {
        i32::from_be_bytes(bytes)
    } else {
        i32::from_le_bytes(bytes)
    }
}

fn client_i32_bytes(value: i32, swap: bool) -> [u8; 4] {
    if swap {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// Decodes one audio chunk into interleaved i16 samples in the stream's
/// channel layout, keeping any incomplete trailing frame in `carry`.
fn decode_esd_samples(format: &EsdFormat, chunk: &[u8], carry: &mut Vec<u8>, swap: bool) -> Vec<i16> {
    carry.extend_from_slice(chunk);
    let frame = format.frame_bytes();
    let usable = carry.len() / frame * frame;
    let mut out = Vec::with_capacity(usable / 2);
    if format.bits16 {
        for pair in carry[..usable].chunks_exact(2) {
            out.push(if swap {
                i16::from_be_bytes([pair[0], pair[1]])
            } else {
                i16::from_le_bytes([pair[0], pair[1]])
            });
        }
    } else {
        for &byte in &carry[..usable] {
            out.push((i32::from(byte) - 128) << 8);
        }
    }
    carry.drain(..usable);
    out
}

/// Shared playback state for one X2Go session's sound: every ESD stream
/// appends converted samples to the same queue a single device thread
/// drains (the server's sink opens one stream at a time in practice).
struct EsdPlayer {
    queue: Arc<Mutex<VecDeque<i16>>>,
    active_rate: Arc<Mutex<u32>>,
}

/// Keeps one stream's playback thread alive; dropping it (stream end)
/// stops the thread.
struct PlaybackGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for PlaybackGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl EsdPlayer {
    fn new() -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            active_rate: Arc::new(Mutex::new(44_100)),
        }
    }

    fn begin_stream(&self, format: EsdFormat) -> PlaybackGuard {
        if let Ok(mut rate) = self.active_rate.lock() {
            *rate = format.rate;
        }
        PlaybackGuard {
            stop: spawn_playback_thread(Arc::clone(&self.queue), format),
        }
    }

    fn push(&self, samples: &[i16]) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        let overflow = queue.len().saturating_add(samples.len()).saturating_sub(MAX_QUEUED_SAMPLES);
        if overflow > 0 {
            let drop = overflow.min(queue.len());
            queue.drain(..drop);
        }
        queue.extend(samples.iter().copied());
    }

    /// Queued latency in samples at the 44100 unit the ESD replies use.
    fn latency_samples_44100(&self) -> i32 {
        let rate = self.active_rate.lock().map(|r| *r).unwrap_or(44_100).max(1);
        let queued = self.queue.lock().map(|q| q.len()).unwrap_or(0);
        let scaled = (queued as u64 * 44_100) / u64::from(rate);
        i32::try_from(scaled).unwrap_or(i32::MAX)
    }
}

#[cfg(not(any(target_os = "android", test)))]
fn spawn_playback_thread(queue: Arc<Mutex<VecDeque<i16>>>, format: EsdFormat) -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let _ = std::thread::Builder::new()
        .name("x2go-esd-playback".to_string())
        .spawn(move || playback_thread_main(queue, thread_stop, format));
    stop
}

#[cfg(any(target_os = "android", test))]
fn spawn_playback_thread(_queue: Arc<Mutex<VecDeque<i16>>>, _format: EsdFormat) -> Arc<AtomicBool> {
    // No native audio on Android in this build (and no device thread in
    // tests, so the queue stays deterministic): samples are queued and
    // drained by nobody (the queue cap keeps memory bounded).
    Arc::new(AtomicBool::new(true))
}

#[cfg(not(any(target_os = "android", test)))]
fn playback_thread_main(queue: Arc<Mutex<VecDeque<i16>>>, stop: Arc<AtomicBool>, format: EsdFormat) {
    use cpal::traits::{DeviceTrait, HostTrait};

    let host = cpal::default_host();
    let Some(device) = host.default_output_device() else {
        return;
    };
    // Prefer the stream's own format; fall back to the device default and
    // let the callback convert (mono<->stereo, nearest-neighbour rate).
    let wanted = cpal::StreamConfig {
        channels: format.channels,
        sample_rate: format.rate,
        buffer_size: cpal::BufferSize::Default,
    };
    if let Some(stream) = open_esd_stream(&device, &wanted, format, &queue) {
        let _stream = stream;
        wait_for_stop(&stop);
        return;
    }
    if let Ok(default_config) = device.default_output_config() {
        let config = default_config.config();
        if let Some(stream) = open_esd_stream(&device, &config, format, &queue) {
            let _stream = stream;
            wait_for_stop(&stop);
        }
    }
}

#[cfg(not(any(target_os = "android", test)))]
fn open_esd_stream(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    source: EsdFormat,
    queue: &Arc<Mutex<VecDeque<i16>>>,
) -> Option<cpal::Stream> {
    use cpal::traits::{DeviceTrait, StreamTrait};

    let stream = device
        .build_output_stream_raw(
            config,
            cpal::SampleFormat::I16,
            make_callback(Arc::clone(queue), source, config.channels, config.sample_rate),
            |_| {},
            None,
        )
        .ok()?;
    stream.play().ok()?;
    Some(stream)
}

#[cfg(not(any(target_os = "android", test)))]
fn wait_for_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Builds the cpal data callback: pulls source-format frames from the
/// queue and converts them to the device layout with a persistent
/// accumulator (nearest-neighbour rate conversion, mono duplicated /
/// stereo averaged when channel counts differ). Runs on the audio thread;
/// a contended lock yields silence for that period instead of blocking.
#[cfg(not(any(target_os = "android", test)))]
fn make_callback(
    queue: Arc<Mutex<VecDeque<i16>>>,
    source: EsdFormat,
    device_channels: u16,
    device_rate: u32,
) -> impl FnMut(&mut cpal::Data, &cpal::OutputCallbackInfo) + Send {
    let mut last_frame = [0i16; 2];
    let mut started = false;
    let mut accumulator: u64 = 0;
    move |data: &mut cpal::Data, _info: &cpal::OutputCallbackInfo| {
        let Some(samples) = data.as_slice_mut::<i16>() else {
            return;
        };
        let Ok(mut queue) = queue.try_lock() else {
            samples.fill(0);
            return;
        };
        samples.fill(0);
        let device_channels = usize::from(device_channels.max(1));
        let source_channels = usize::from(source.channels.max(1));
        let total_frames = samples.len() / device_channels;
        for frame in 0..total_frames {
            accumulator += u64::from(source.rate.max(1));
            let mut consumed = false;
            while accumulator >= u64::from(device_rate.max(1)) {
                accumulator -= u64::from(device_rate.max(1));
                if queue.len() >= source_channels {
                    last_frame[0] = queue.pop_front().unwrap_or(0);
                    last_frame[1] = if source_channels > 1 {
                        queue.pop_front().unwrap_or(0)
                    } else {
                        last_frame[0]
                    };
                    consumed = true;
                } else {
                    // Starved mid-period: drop the fractional debt and emit
                    // the held frame (or silence before the first frame).
                    accumulator = 0;
                    break;
                }
            }
            if consumed {
                started = true;
            }
            if !started {
                continue;
            }
            let (left, right) = match (source_channels, device_channels) {
                (2, 1) => {
                    let mixed = (i32::from(last_frame[0]) + i32::from(last_frame[1])) / 2;
                    (mixed as i16, mixed as i16)
                }
                (1, _) => (last_frame[0], last_frame[0]),
                _ => (last_frame[0], last_frame[1]),
            };
            let base = frame * device_channels;
            samples[base] = left;
            if device_channels > 1 {
                samples[base + 1] = right;
            }
        }
    }
}

/// Serves one ESD connection: connect handshake, then either a playback
/// stream (decoded into the shared player), a record/monitor stream
/// (answered with silence), or the small request/reply exchanges.
async fn serve_esd_stream<S>(mut stream: S, player: Arc<EsdPlayer>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut swap = false;
    let mut connected = false;
    loop {
        let mut id_bytes = [0u8; 4];
        if stream.read_exact(&mut id_bytes).await.is_err() {
            return;
        }
        let request = if connected {
            read_client_i32(id_bytes, swap)
        } else {
            // Before the connect handshake fixes the byte order, accept
            // whichever reading yields a known request id.
            let le = i32::from_le_bytes(id_bytes);
            let be = i32::from_be_bytes(id_bytes);
            if (0..=ESD_GET_LATENCY).contains(&le) {
                le
            } else if (0..=ESD_GET_LATENCY).contains(&be) {
                swap = true;
                be
            } else {
                return;
            }
        };
        match request {
            ESD_CONNECT => {
                let mut payload = [0u8; ESD_KEY_LEN + 4];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let ekey = u32::from_ne_bytes(payload[ESD_KEY_LEN..].try_into().unwrap());
                if ekey == ESD_ENDIAN_KEY {
                    swap = false;
                } else if ekey == ESD_SWAP_ENDIAN_KEY {
                    swap = true;
                } else {
                    return;
                }
                connected = true;
                // PA writes this reply in server native order (see the
                // module notes); on little-endian hosts that is `01 00 00 00`.
                if stream.write_all(&1i32.to_ne_bytes()).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
            }
            ESD_STREAM_PLAY => {
                let Some(format) = read_esd_stream_header(&mut stream, swap).await else {
                    return;
                };
                let _guard = player.begin_stream(format);
                let mut carry: Vec<u8> = Vec::new();
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let samples = decode_esd_samples(&format, &buffer[..n], &mut carry, swap);
                            if !samples.is_empty() {
                                player.push(&samples);
                            }
                        }
                    }
                }
            }
            ESD_STREAM_RECORD | ESD_STREAM_MONITOR => {
                let Some(format) = read_esd_stream_header(&mut stream, swap).await else {
                    return;
                };
                // No microphone path in this build: answer with silence at
                // the requested format until the peer goes away.
                let silence = vec![0u8; 4096 * format.frame_bytes()];
                loop {
                    if stream.write_all(&silence).await.is_err() {
                        return;
                    }
                    if stream.flush().await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            ESD_STANDBY | ESD_RESUME => {
                let mut payload = [0u8; ESD_KEY_LEN + 4];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                // Two native-order ints, as PA's standby/resume handler sends.
                let mut reply = Vec::with_capacity(8);
                reply.extend_from_slice(&1i32.to_ne_bytes());
                reply.extend_from_slice(&0i32.to_ne_bytes());
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
            }
            ESD_INFO_SERVER => {
                let mut payload = [0u8; 4];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let mut reply = Vec::with_capacity(12);
                reply.extend_from_slice(&client_i32_bytes(0, swap));
                reply.extend_from_slice(&client_i32_bytes(44_100, swap));
                reply.extend_from_slice(&client_i32_bytes(ESD_STEREO | ESD_BITS16, swap));
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
            }
            ESD_GET_LATENCY => {
                let latency = player.latency_samples_44100();
                if stream
                    .write_all(&client_i32_bytes(latency, swap))
                    .await
                    .is_err()
                {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

async fn read_esd_stream_header<S>(stream: &mut S, swap: bool) -> Option<EsdFormat>
where
    S: AsyncRead + Unpin,
{
    let mut format_bytes = [0u8; 4];
    let mut rate_bytes = [0u8; 4];
    let mut name = [0u8; ESD_NAME_MAX];
    stream.read_exact(&mut format_bytes).await.ok()?;
    stream.read_exact(&mut rate_bytes).await.ok()?;
    stream.read_exact(&mut name).await.ok()?;
    let format = read_client_i32(format_bytes, swap);
    let rate = read_client_i32(rate_bytes, swap);
    EsdFormat::from_wire(format, rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(local: &str) -> SharedRoot {
        SharedRoot {
            local: PathBuf::from(local),
            remote: root_remote_string(Path::new(local)),
        }
    }

    #[test]
    fn normalize_clamps_dotdot_at_root() {
        assert_eq!(normalize_remote_path("/a/b/../c"), "/a/c");
        assert_eq!(normalize_remote_path("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_remote_path("//a///b/./c/"), "/a/b/c");
        assert_eq!(normalize_remote_path("/"), "/");
        assert_eq!(normalize_remote_path(""), "/");
    }

    #[test]
    fn root_resolution_confines_prefixes() {
        let handler = FsSftpHandler::new(vec![root("/home/me/docs")]);
        let (local, canonical) = handler.resolve("/home/me/docs/sub/file.txt").unwrap();
        assert_eq!(local, PathBuf::from("/home/me/docs/sub/file.txt"));
        assert_eq!(canonical, "/home/me/docs/sub/file.txt");
        // A sibling sharing a string prefix is not inside the root; with a
        // single root the root-relative fallback maps it underneath, which
        // stays confined.
        let (local, _) = handler.resolve("/home/me/docs-evil/x").unwrap();
        assert!(local.starts_with("/home/me/docs/") || local == PathBuf::from("/home/me/docs"));
        // Exact root.
        let (local, canonical) = handler.resolve("/home/me/docs").unwrap();
        assert_eq!(local, PathBuf::from("/home/me/docs"));
        assert_eq!(canonical, "/home/me/docs");
        // Escape attempt collapses into the root.
        let (local, _) = handler.resolve("/home/me/docs/../../etc/shadow").unwrap();
        assert_eq!(local, PathBuf::from("/home/me/etc/shadow"));
    }

    #[test]
    fn multi_root_resolution_rejects_foreign_paths() {
        let handler = FsSftpHandler::new(vec![root("/home/me/docs"), root("/srv/share")]);
        assert!(handler.resolve("/srv/share/a.txt").is_ok());
        assert!(handler.resolve("/etc/passwd").is_err());
        assert!(handler.resolve("/home/me/docs2/a.txt").is_err());
    }

    #[test]
    fn windows_drive_becomes_cygwin_root() {
        assert_eq!(
            root_remote_string(Path::new("C:\\Users\\me\\docs")),
            "/cygdrive/c/Users/me/docs"
        );
        assert_eq!(root_remote_string(Path::new("/home/me/docs")), "/home/me/docs");
    }

    #[test]
    fn keyfile_layout_matches_mountdirs() {
        let keyfile = build_fs_keyfile(
            "-----BEGIN OPENSSH PRIVATE KEY-----\naaa\n-----END OPENSSH PRIVATE KEY-----\n\n",
            "ssh-ed25519 AAAAtest\n",
        );
        let mut parts = keyfile.split(RSA_IDENTITY_MARKER);
        let before = parts.next().unwrap();
        let after = parts.next().unwrap();
        assert!(before.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        assert_eq!(after, "ssh-ed25519 AAAAtest\n");
        assert!(parts.next().is_none());
    }

    #[test]
    fn generated_keypair_round_trips() {
        let keypair = generate_ed25519_keypair().unwrap();
        assert!(keypair.private_pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(keypair.public_openssh.starts_with("ssh-ed25519 "));
        let parsed = PrivateKey::from_openssh(keypair.private_pem.as_bytes()).unwrap();
        assert_eq!(parsed.public_key().key_data(), keypair.public_key.key_data());
    }

    #[test]
    fn mount_and_unmount_commands_are_quoted() {
        let mount = mount_command(
            "user_stF0",
            "me",
            "~bob/.x2go/ssh/key1",
            &["/home/me/docs".to_string(), "/cygdrive/c/data".to_string()],
            7022,
        );
        assert_eq!(
            mount,
            "export HOSTNAME && x2gomountdirs dir 'user_stF0' 'me' '~bob/.x2go/ssh/key1' '/home/me/docs:/cygdrive/c/data__REVERSESSH_PORT__7022'"
        );
        let unmount = unmount_command("user_stF0", "/home/me/docs");
        assert_eq!(unmount, "export HOSTNAME && x2goumount_session 'user_stF0' '/home/me/docs'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn esd_format_parsing() {
        let f = EsdFormat::from_wire(ESD_STEREO | ESD_BITS16, 44_100).unwrap();
        assert!(f.bits16 && f.channels == 2 && f.rate == 44_100 && f.frame_bytes() == 4);
        let f = EsdFormat::from_wire(ESD_MONO, 8000).unwrap();
        assert!(!f.bits16 && f.channels == 1 && f.frame_bytes() == 1);
        assert!(EsdFormat::from_wire(ESD_STEREO | ESD_BITS16, 0).is_none());
        assert!(EsdFormat::from_wire(0x30, 44_100).is_none());
    }

    #[test]
    fn esd_sample_decoding_handles_carry_and_endian() {
        let format = EsdFormat {
            bits16: true,
            channels: 1,
            rate: 44_100,
        };
        let mut carry = Vec::new();
        // Little-endian 16-bit mono: 0x0102, then a split frame.
        let samples = decode_esd_samples(&format, &[0x02, 0x01, 0xFF], &mut carry, false);
        assert_eq!(samples, vec![0x0102]);
        let samples = decode_esd_samples(&format, &[0x7F], &mut carry, false);
        assert_eq!(samples, vec![0x7FFF]);
        // Big-endian read of the same layout.
        let mut carry = Vec::new();
        let samples = decode_esd_samples(&format, &[0x01, 0x02], &mut carry, true);
        assert_eq!(samples, vec![0x0102]);
        // 8-bit unsigned, midpoint 128.
        let format8 = EsdFormat {
            bits16: false,
            channels: 1,
            rate: 44_100,
        };
        let mut carry = Vec::new();
        let samples = decode_esd_samples(&format8, &[128, 255, 0], &mut carry, false);
        assert_eq!(samples, vec![0, 127 << 8, -128 << 8]);
    }

    #[test]
    fn login_name_validation() {
        assert!(valid_login_name("alice"));
        assert!(valid_login_name("al.ice-1_2"));
        assert!(!valid_login_name("-rf"));
        assert!(!valid_login_name("a b"));
        assert!(!valid_login_name(""));
        assert!(!valid_login_name(&"x".repeat(65)));
    }

    #[test]
    fn attrs_carry_mode_and_times() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("note.txt");
        std::fs::write(&file_path, b"hello").unwrap();
        let metadata = std::fs::metadata(&file_path).unwrap();
        let attrs = attrs_from_metadata(&metadata);
        assert_eq!(attrs.size, Some(5));
        assert!(attrs.mtime.is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(attrs.permissions, Some(metadata.mode()));
            assert!(attrs.permissions.unwrap() & 0o170000 == 0o100000);
        }
    }

    #[test]
    fn keyfile_private_part_parses_as_identity() {
        let client = generate_ed25519_keypair().unwrap();
        let host = generate_ed25519_keypair().unwrap();
        let keyfile = build_fs_keyfile(&client.private_pem, &host.public_openssh);
        let (before, after) = keyfile.split_once(RSA_IDENTITY_MARKER).unwrap();
        let parsed = PrivateKey::from_openssh(before.as_bytes()).unwrap();
        assert_eq!(parsed.public_key().key_data(), client.public_key.key_data());
        assert!(after.starts_with("ssh-ed25519 "));
    }

    #[tokio::test]
    async fn embedded_auth_accepts_only_the_generated_key() {
        use russh::server::Handler as _;
        let mine = generate_ed25519_keypair().unwrap();
        let other = generate_ed25519_keypair().unwrap();
        let mut session = FsSession {
            channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            roots: Vec::new(),
            authorized: mine.public_key.clone(),
        };
        let algo = Algorithm::Ed25519;
        let offered = VerifiedPublicKey {
            public_key: &mine.public_key,
            algorithm: &algo,
        };
        assert!(matches!(session.auth_publickey("u", offered).await.unwrap(), Auth::Accept));
        let offered = VerifiedPublicKey {
            public_key: &other.public_key,
            algorithm: &algo,
        };
        assert!(matches!(session.auth_publickey("u", offered).await.unwrap(), Auth::Reject));
        // Password auth is never accepted by the embedded server.
        assert!(matches!(session.auth_password("u", "x").await.unwrap(), Auth::Reject));
    }

    #[tokio::test]
    async fn sftp_handler_serves_confined_tree() {
        use russh_sftp::server::Handler as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("note.txt"), b"hello").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("a.bin"), [1u8, 2, 3]).unwrap();
        let remote_root = root_remote_string(&root);
        let mut handler = FsSftpHandler::new(vec![SharedRoot {
            local: root.clone(),
            remote: remote_root.clone(),
        }]);

        let attrs = handler.stat(1, remote_root.clone()).await.unwrap();
        assert!(attrs.attrs.is_dir());
        let names = handler.realpath(2, remote_root.clone()).await.unwrap();
        assert_eq!(names.files[0].filename, remote_root);

        let opened = handler
            .open(3, format!("{remote_root}/note.txt"), OpenFlags::READ, FileAttributes::default())
            .await
            .unwrap();
        let data = handler.read(4, opened.handle.clone(), 0, 100).await.unwrap();
        assert_eq!(data.data, b"hello");
        assert_eq!(
            handler.read(5, opened.handle.clone(), 5, 100).await.unwrap_err(),
            StatusCode::Eof
        );
        handler.close(6, opened.handle.clone()).await.unwrap();

        // Dot-dot inside the root stays inside the root.
        let opened = handler
            .open(7, format!("{remote_root}/sub/../note.txt"), OpenFlags::READ, FileAttributes::default())
            .await
            .unwrap();
        let data = handler.read(8, opened.handle.clone(), 0, 5).await.unwrap();
        assert_eq!(data.data, b"hello");
        handler.close(9, opened.handle).await.unwrap();

        let dir_handle = handler.opendir(10, remote_root.clone()).await.unwrap();
        let listing = handler.readdir(11, dir_handle.handle.clone()).await.unwrap();
        let names: Vec<&str> = listing.files.iter().map(|f| f.filename.as_str()).collect();
        assert!(names.contains(&"note.txt") && names.contains(&"sub"));
        assert_eq!(
            handler.readdir(12, dir_handle.handle.clone()).await.unwrap_err(),
            StatusCode::Eof
        );
        handler.close(13, dir_handle.handle.clone()).await.unwrap();

        let opened = handler
            .open(
                14,
                format!("{remote_root}/new.txt"),
                OpenFlags::WRITE | OpenFlags::CREATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        handler.write(15, opened.handle.clone(), 0, b"xyz".to_vec()).await.unwrap();
        handler.close(16, opened.handle).await.unwrap();
        assert_eq!(std::fs::read(root.join("new.txt")).unwrap(), b"xyz");

        handler
            .rename(17, format!("{remote_root}/new.txt"), format!("{remote_root}/renamed.txt"))
            .await
            .unwrap();
        handler.remove(18, format!("{remote_root}/renamed.txt")).await.unwrap();
        handler.mkdir(19, format!("{remote_root}/made"), FileAttributes::default()).await.unwrap();
        handler.rmdir(20, format!("{remote_root}/made")).await.unwrap();

        // Foreign absolute paths never escape: with one root requested
        // paths map underneath it, where they simply do not exist.
        assert_eq!(
            handler.stat(21, "/etc/passwd".to_string()).await.unwrap_err(),
            StatusCode::NoSuchFile
        );
    }

    #[tokio::test]
    async fn esd_stream_handshake_and_playback() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let player = Arc::new(EsdPlayer::new());
        let server_player = Arc::clone(&player);
        let serve = tokio::spawn(async move {
            serve_esd_stream(server, server_player).await;
        });

        // Connect handshake (little-endian client).
        let mut packet = Vec::new();
        packet.extend_from_slice(&0i32.to_le_bytes());
        packet.extend_from_slice(&[0u8; ESD_KEY_LEN]);
        packet.extend_from_slice(&ESD_ENDIAN_KEY.to_le_bytes());
        client.write_all(&packet).await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, 1i32.to_ne_bytes());

        // Server info.
        let mut packet = Vec::new();
        packet.extend_from_slice(&ESD_INFO_SERVER.to_le_bytes());
        packet.extend_from_slice(&0i32.to_le_bytes());
        client.write_all(&packet).await.unwrap();
        let mut reply3 = [0u8; 12];
        client.read_exact(&mut reply3).await.unwrap();
        let le = |b: &[u8]| i32::from_le_bytes(b.try_into().unwrap());
        assert_eq!(le(&reply3[0..4]), 0);
        assert_eq!(le(&reply3[4..8]), 44_100);
        assert_eq!(le(&reply3[8..12]), ESD_STEREO | ESD_BITS16);

        // Latency before any stream.
        client.write_all(&ESD_GET_LATENCY.to_le_bytes()).await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(le(&reply), 0);

        // Stream play: stereo 16-bit frames (1000,-1000), (2000,-2000).
        let mut packet = Vec::new();
        packet.extend_from_slice(&ESD_STREAM_PLAY.to_le_bytes());
        packet.extend_from_slice(&(ESD_STEREO | ESD_BITS16).to_le_bytes());
        packet.extend_from_slice(&44_100i32.to_le_bytes());
        packet.extend_from_slice(&[0u8; ESD_NAME_MAX]);
        for sample in [1000i16, -1000, 2000, -2000] {
            packet.extend_from_slice(&sample.to_le_bytes());
        }
        client.write_all(&packet).await.unwrap();
        client.flush().await.unwrap();

        let expected = vec![1000i16, -1000, 2000, -2000];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut saw_samples = false;
        while std::time::Instant::now() < deadline {
            {
                let queue = player.queue.lock().unwrap();
                if queue.iter().copied().collect::<Vec<_>>() == expected {
                    saw_samples = true;
                }
            }
            if saw_samples {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(5), serve).await;
        assert!(saw_samples, "decoded ESD samples never appeared in the playback queue");
    }
}

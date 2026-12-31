//! Plain Telnet (RFC 854) session: an interactive terminal stream and nothing else.
//!
//! Telnet has no file operations, so this session implements [`RemoteSession`]
//! only so a Telnet tab can sit in the same tab table as every other protocol;
//! every operation it does not have is refused with
//! [`ProtoError::UnsupportedCapability`] naming the session's own scheme.
//!
//! The transport is the tab's normal proxy / SSH jump path:
//! - a direct connection goes through [`connect_stream_maybe_proxied`], which
//!   covers SOCKS4, SOCKS5, HTTP CONNECT, a telnet proxy and a local command;
//! - an SSH jump opens an in-memory `direct-tcpip` stream over the bastion
//!   (a relay-backed proxy is not used here, because it would put the Telnet
//!   bytes in a loopback socket instead of the tunnel the user configured).
//!
//! Outbound terminal bytes are forwarded unchanged; the server's payload is
//! forwarded after [`TelnetDeframer`] strips Telnet commands (`IAC` ...) so
//! the terminal only ever sees text. No option is negotiated (no WILL/DO is
//! sent), so a server's own option requests are simply never answered: the
//! one reply owed is the window-size subnegotiation (RFC 1073), sent when the
//! server asks for it.
//!
//! Credentials (when a site stores a username/password) are written as one
//! `username` then `password` login attempt once the stream is up; the
//! server's prompts and replies travel through the same stream.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sshboss_platform::AsyncStream;
use sshboss_types::{FileEntry, ProtocolScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::proxy::{connect_stream_maybe_proxied, ProxyConfig};
use crate::ssh::SshConnectConfig;
use crate::tunnel::SshJumpTunnel;
use crate::{ProtoError, RemoteSession};

const IAC: u8 = 255;
const SB: u8 = 250;
const SE: u8 = 240;

/// A Telnet window-size option request the server may send.
///
/// The session does not negotiate options on its own, but a server that sends
/// the window-size subnegotiation is answered with the terminal's current size
/// in the same fixed-width `IAC SB 31 IAC SE` form, because a server that asks
/// for it will otherwise format its output for an unknown width.
const OPT_NAWS: u8 = 31;

/// A connection configuration for a Telnet session.
#[derive(Debug, Clone)]
pub struct TelnetConnectConfig {
    pub host: String,
    pub port: u16,
    /// Written to the server once, immediately after the terminal's stream is
    /// up. The server's prompts arrive through the stream itself.
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub proxy: Option<ProxyConfig>,
    pub timeout: Duration,
}

#[derive(Debug)]
enum TelnetCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Output/lifecycle events emitted by an active Telnet terminal stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelnetEvent {
    Data(Vec<u8>),
    /// The session ended. `reason` is present when the session failed with
    /// something the person at the keyboard can act on.
    Closed(Option<String>),
}

/// Cloneable sender handle controlling one Telnet terminal stream.
#[derive(Clone, Debug)]
pub struct TelnetSessionHandle {
    tx: mpsc::UnboundedSender<TelnetCommand>,
}

impl TelnetSessionHandle {
    pub fn write_bytes(&self, bytes: Vec<u8>) -> Result<(), ProtoError> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.tx
            .send(TelnetCommand::Write(bytes))
            .map_err(|_| ProtoError::Transport("Telnet session is closed.".to_string()))
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<(), ProtoError> {
        self.tx
            .send(TelnetCommand::Resize {
                cols: cols.clamp(1, u32::from(u16::MAX)) as u16,
                rows: rows.clamp(1, u32::from(u16::MAX)) as u16,
            })
            .map_err(|_| ProtoError::Transport("Telnet session is closed.".to_string()))
    }

    pub fn close(&self) {
        let _ = self.tx.send(TelnetCommand::Close);
    }
}

/// The NAWS subnegotiation for `cols` x `rows`, with every `0xFF` byte doubled
/// and the option delimiter escaped, per RFC 1073 and RFC 854.
fn naws_response(cols: u16, rows: u16) -> Vec<u8> {
    let mut out = vec![IAC, SB, OPT_NAWS];
    for byte in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
    out.push(IAC);
    out.push(SE);
    out
}

/// The index just past an `IAC SB ... IAC SE` subnegotiation that starts at `i`,
/// or `None` when the terminator has not arrived yet.
fn subnegotiation_end(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 2;
    while j + 1 < bytes.len() {
        if bytes[j] == IAC {
            match bytes[j + 1] {
                SE => return Some(j + 2),
                // A doubled 0xFF inside the payload is data, not a terminator.
                IAC => j += 2,
                _ => return Some(j + 2),
            }
        } else {
            j += 1;
        }
    }
    None
}

/// The chunks of a Telnet byte stream that carry terminal output, in order, and
/// whether the stream asked for the window size.
///
/// Complete `IAC SB ... IAC SE` subnegotiations and the three-byte `IAC`
/// option commands are taken out of the payload; a trailing partial command is
/// held back until more bytes arrive, so a command split across two reads is
/// not shown to the terminal as text.
struct TelnetDeframer {
    pending: Vec<u8>,
    naws_requested: bool,
}

impl TelnetDeframer {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            naws_requested: false,
        }
    }

    /// Consumes `incoming` and returns the bytes that are terminal output.
    /// Whether a window-size reply is owed is read with
    /// [`Self::take_naws_request`], which clears the flag.
    ///
    /// A Telnet command is three bytes (`IAC` + WILL/WONT/DO/DONT/SB + option),
    /// so a command split across reads leaves those one or two bytes in
    /// `pending` until the rest arrives; a leading `IAC` of a longer or unknown
    /// command is dropped rather than shown as text.
    fn feed(&mut self, incoming: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(incoming);
        let mut out = Vec::with_capacity(self.pending.len());
        let mut i = 0usize;
        {
            let bytes = &self.pending;
            while i < bytes.len() {
                if bytes[i] != IAC {
                    out.push(bytes[i]);
                    i += 1;
                    continue;
                }
                // `IAC` begins a command; wait for at least the command byte.
                if i + 1 >= bytes.len() {
                    break;
                }
                match bytes[i + 1] {
                    IAC => {
                        // A doubled 0xFF is one literal 0xFF of output.
                        out.push(IAC);
                        i += 2;
                    }
                    SB => {
                        let Some(end) = subnegotiation_end(bytes, i) else {
                            break;
                        };
                        // A window-size subnegotiation carries the option byte
                        // in the third position; anything else is left alone.
                        if bytes.get(i + 2) == Some(&OPT_NAWS) {
                            self.naws_requested = true;
                        }
                        i = end;
                    }
                    // WILL / WONT / DO / DONT and the will-follow / wont-follow
                    // forms each carry one option byte and get no answer here.
                    251..=254 => {
                        if i + 2 >= bytes.len() {
                            break;
                        }
                        i += 3;
                    }
                    // Any other command is two bytes and not ours to answer.
                    _ => {
                        i += 2;
                    }
                }
            }
        }
        self.pending.drain(..i);
        out
    }

    fn take_naws_request(&mut self) -> bool {
        std::mem::take(&mut self.naws_requested)
    }
}

/// Connected Telnet session.
///
/// `connect` proves the endpoint accepts a connection and keeps that stream
/// for the first terminal attached to the tab; the SSH jump tunnel (when there
/// is one) is held for the life of the session, the way the other relayed
/// protocols hold theirs, so it is not torn down while the terminal is using it.
pub struct TelnetSession {
    config: TelnetConnectConfig,
    target: String,
    jump: Option<SshJumpTunnel>,
    /// The stream `connect` opened to prove the endpoint answers. The first
    /// terminal takes it instead of making the server hand out a second one.
    pending_stream: std::sync::Mutex<Option<Box<dyn AsyncStream>>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl TelnetSession {
    /// Opens the transport (through the configured proxy, or an SSH jump when
    /// one is set) and checks that it accepts a connection.
    pub async fn connect(
        cfg: TelnetConnectConfig,
        tunnel_ssh_cfg: Option<&SshConnectConfig>,
    ) -> Result<Self, ProtoError> {
        if cfg.host.trim().is_empty() || cfg.host == "*" {
            return Err(ProtoError::Transport(
                "Refusing empty or wildcard destination host.".to_string(),
            ));
        }
        if cfg.port == 0 {
            return Err(ProtoError::Transport(
                "Telnet requires a port (default 23).".to_string(),
            ));
        }
        let jump = match tunnel_ssh_cfg {
            Some(tunnel_cfg) => Some(SshJumpTunnel::connect(tunnel_cfg.clone()).await?),
            None => None,
        };
        let stream = Self::open_transport(&cfg, jump.as_ref()).await?;
        Ok(Self {
            target: format!("{}:{}", cfg.host, cfg.port),
            config: cfg,
            jump,
            pending_stream: std::sync::Mutex::new(Some(stream)),
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// One stream to the configured endpoint: an in-memory `direct-tcpip`
    /// channel over the jump tunnel, or the tab's proxy route.
    async fn open_transport(
        cfg: &TelnetConnectConfig,
        jump: Option<&SshJumpTunnel>,
    ) -> Result<Box<dyn AsyncStream>, ProtoError> {
        let open = async {
            match jump {
                Some(tunnel) => {
                    tunnel
                        .open_destination_stream(&cfg.host, cfg.port, 0)
                        .await
                        .map_err(|e| e.to_string())
                }
                None => {
                    connect_stream_maybe_proxied(&cfg.host, cfg.port, cfg.proxy.as_ref(), cfg.timeout)
                        .await
                        .map_err(|e| e.to_string())
                }
            }
        };
        // `connect_tcp_maybe_proxied` bounds its own dial (and `proxy.rs` words
        // the timeout error the same way); a jump tunnel's channel open is not
        // bounded there, so the one deadline covers both routes.
        let endpoint = format!("{}:{}", cfg.host, cfg.port);
        match tokio::time::timeout(cfg.timeout.max(Duration::from_secs(1)), open).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(ProtoError::Transport(error)),
            Err(_) => Err(ProtoError::Transport(format!(
                "Timed out connecting to {endpoint}."
            ))),
        }
    }

    /// Opens one interactive stream to the same endpoint this session reached.
    /// The jump tunnel (when there is one) is reused, and a proxy is applied
    /// exactly as it was at connect time.
    ///
    /// The stream is the session: once it has ended the tab is disconnected
    /// and a new stream is a new login, which the tab's own reconnect makes.
    pub async fn open_stream(
        &self,
        cols: u16,
        rows: u16,
    ) -> Result<(TelnetSessionHandle, mpsc::UnboundedReceiver<TelnetEvent>), ProtoError> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ProtoError::Transport(
                "The Telnet connection has ended; reconnect the session to open another terminal."
                    .to_string(),
            ));
        }
        let pending = self
            .pending_stream
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        let stream = match pending {
            Some(stream) => stream,
            None => Self::open_transport(&self.config, self.jump.as_ref()).await?,
        };
        let (username, password) = (
            self.config.username.clone(),
            self.config.password.as_ref().map(|p| p.to_string()),
        );
        Ok(start_telnet_stream(
            stream,
            username,
            password,
            cols.max(1),
            rows.max(1),
            Arc::clone(&self.closed),
        ))
    }

    pub fn target(&self) -> &str {
        &self.target
    }
}

/// Drives one Telnet stream: forwards input to the server, output back to the
/// caller, answers window-size requests, and reports the ending once.
fn start_telnet_stream(
    stream: Box<dyn AsyncStream>,
    username: Option<String>,
    password: Option<String>,
    cols: u16,
    rows: u16,
    closed: Arc<std::sync::atomic::AtomicBool>,
) -> (
    TelnetSessionHandle,
    mpsc::UnboundedReceiver<TelnetEvent>,
) {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<TelnetCommand>();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel::<TelnetEvent>();
    let password = password.map(Zeroizing::new);

    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut deframer = TelnetDeframer::new();
        let mut cols = cols;
        let mut rows = rows;
        let mut login: VecDeque<Zeroizing<Vec<u8>>> = VecDeque::new();
        if let Some(user) = username.filter(|u| !u.is_empty()) {
            login.push_back(Zeroizing::new(format!("{user}\r\n").into_bytes()));
        }
        if let Some(pass) = password.as_ref().filter(|p| !p.is_empty()) {
            login.push_back(Zeroizing::new(format!("{}\r\n", pass.as_str()).into_bytes()));
        }

        // A login name and password are sent once, as soon as the stream is up,
        // without waiting for a prompt: a Telnet server that asks for them
        // before it prints anything would otherwise hold the session.
        for line in login.drain(..) {
            if writer.write_all(line.as_slice()).await.is_err() {
                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = evt_tx.send(TelnetEvent::Closed(Some(
                    "The Telnet connection ended before the login could be sent.".to_string(),
                )));
                return;
            }
        }
        if writer.flush().await.is_err() {
            closed.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = evt_tx.send(TelnetEvent::Closed(Some(
                "The Telnet connection ended before the login could be sent.".to_string(),
            )));
            return;
        }

        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                biased;
                read = reader.read(&mut buf) => {
                    match read {
                        Ok(0) => {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = evt_tx.send(TelnetEvent::Closed(None));
                            break;
                        }
                        Ok(n) => {
                            let output = deframer.feed(&buf[..n]);
                            if !output.is_empty() {
                                let _ = evt_tx.send(TelnetEvent::Data(output));
                            }
                            if deframer.take_naws_request() {
                                if writer.write_all(&naws_response(cols, rows)).await.is_err() {
                                    closed.store(true, std::sync::atomic::Ordering::SeqCst);
                                    let _ = evt_tx.send(TelnetEvent::Closed(None));
                                    break;
                                }
                                let _ = writer.flush().await;
                            }
                        }
                        Err(error) => {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = evt_tx.send(TelnetEvent::Closed(Some(format!(
                                "The Telnet connection failed: {error}"
                            ))));
                            break;
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TelnetCommand::Write(bytes)) => {
                            if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                                let _ = evt_tx.send(TelnetEvent::Closed(None));
                                break;
                            }
                        }
                        Some(TelnetCommand::Resize { cols: c, rows: r }) => {
                            cols = c.max(1);
                            rows = r.max(1);
                        }
                        Some(TelnetCommand::Close) | None => {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = writer.shutdown().await;
                            let _ = evt_tx.send(TelnetEvent::Closed(None));
                            break;
                        }
                    }
                }
            }
        }
    });

    (
        TelnetSessionHandle { tx: cmd_tx },
        evt_rx,
    )
}

#[async_trait]
impl RemoteSession for TelnetSession {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::Telnet
    }

    async fn pwd(&self) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("pwd", self.scheme()))
    }

    async fn stat(&self, _remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("stat", self.scheme()))
    }

    async fn list_dir(&self, _remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("list_dir", self.scheme()))
    }

    async fn mkdir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("mkdir", self.scheme()))
    }

    async fn remove_file(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("remove_file", self.scheme()))
    }

    async fn remove_dir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("remove_dir", self.scheme()))
    }

    async fn rename(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("rename", self.scheme()))
    }

    async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("copy_file", self.scheme()))
    }

    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("symlink", self.scheme()))
    }

    async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("chmod", self.scheme()))
    }

    async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("set_mtime", self.scheme()))
    }

    async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("checksum", self.scheme()))
    }

    async fn download(
        &self,
        _remote_path: &str,
        _opts: crate::TransferRequest,
        _sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        _progress: Option<&crate::ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("download", self.scheme()))
    }

    async fn upload(
        &self,
        _remote_path: &str,
        _opts: crate::TransferRequest,
        _source: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
        _total_size: Option<u64>,
        _progress: Option<&crate::ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("upload", self.scheme()))
    }

    /// Telnet has no directory to confirm, and `connect` has already proved the
    /// endpoint accepts a connection.
    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        Ok(())
    }

    async fn close(&self) -> Result<(), ProtoError> {
        self.closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // A stream `connect` opened for a terminal that was never attached is
        // shut down here; one already handed to a terminal is closed by it.
        let pending = self.pending_stream.lock().ok().and_then(|mut slot| slot.take());
        if let Some(mut stream) = pending {
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut *stream).await;
        }
        if let Some(jump) = &self.jump {
            let _ = jump.close().await;
        }
        Ok(())
    }

    fn connection_lost(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn telnet_session(&self) -> Option<&TelnetSession> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A byte stream with one end held by the test.
    fn duplex_pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(64 * 1024)
    }

    #[tokio::test]
    async fn forwards_plain_bytes_in_both_directions() {
        let (server, client) = duplex_pair();
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (handle, mut events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, Arc::clone(&closed));

        let (mut server_reader, mut server_writer) = tokio::io::split(server);
        server_writer.write_all(b"login: ").await.unwrap();
        server_writer.flush().await.unwrap();

        let mut seen = Vec::new();
        while seen.is_empty() {
            if let Some(TelnetEvent::Data(bytes)) = events.recv().await {
                seen.extend_from_slice(&bytes);
            }
        }
        assert_eq!(seen, b"login: ");

        handle.write_bytes(b"alice\r\n".to_vec()).unwrap();
        let mut line = [0u8; 7];
        server_reader.read_exact(&mut line).await.unwrap();
        assert_eq!(&line, b"alice\r\n");

        handle.close();
        let ended = events.recv().await;
        assert!(matches!(ended, Some(TelnetEvent::Closed(None))));
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
        let _ = server_writer.shutdown().await;
    }

    #[tokio::test]
    async fn a_requested_window_size_is_answered_and_kept_out_of_the_output() {
        let (server, client) = duplex_pair();
        let (handle, mut events) = start_telnet_stream(
            Box::new(client),
            None,
            None,
            132,
            43,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let (mut server_reader, mut server_writer) = tokio::io::split(server);

        // `IAC DO NAWS`, then the server's own window-size request, then text.
        let mut request = vec![IAC, 253, OPT_NAWS, IAC, SB, OPT_NAWS, IAC, SE];
        request.extend_from_slice(b"ready\r\n");
        // Split across two writes so the deframer has to hold the command.
        let (a, b) = request.split_at(3);
        server_writer.write_all(a).await.unwrap();
        server_writer.flush().await.unwrap();
        server_writer.write_all(b).await.unwrap();
        server_writer.flush().await.unwrap();

        let mut seen = Vec::new();
        while seen.is_empty() {
            if let Some(TelnetEvent::Data(bytes)) = events.recv().await {
                seen.extend_from_slice(&bytes);
            }
        }
        assert_eq!(seen, b"ready\r\n", "no Telnet command reaches the terminal as text");

        // The reply is `IAC SB NAWS <cols hi><cols lo><rows hi><rows lo> IAC SE`.
        let mut reply = vec![0u8; 9];
        server_reader.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            vec![IAC, SB, OPT_NAWS, 0, 132, 0, 43, IAC, SE]
        );

        handle.close();
        let _ = events.recv().await;
    }

    #[test]
    fn a_split_subnegotiation_is_never_shown_as_text() {
        let mut deframer = TelnetDeframer::new();
        assert_eq!(deframer.feed(&[b'o', b'k', IAC, SB, OPT_NAWS]), b"ok");
        assert!(!deframer.take_naws_request());
        assert_eq!(deframer.feed(&[IAC, SE, b'!']), b"!");
        assert!(deframer.take_naws_request());
    }

    #[test]
    fn a_split_option_command_is_held_until_it_is_complete() {
        let mut deframer = TelnetDeframer::new();
        // `IAC DO NAWS` split after the command byte: the option byte must
        // not appear as text.
        assert_eq!(deframer.feed(&[b'a', IAC, 253]), b"a");
        assert_eq!(deframer.feed(&[OPT_NAWS, b'b']), b"b");
        assert_eq!(deframer.feed(&[IAC, 254, 1, b'c']), b"c");
        assert!(!deframer.take_naws_request());
    }

    #[test]
    fn a_doubled_iac_is_one_literal_byte_of_output() {
        let mut deframer = TelnetDeframer::new();
        assert_eq!(deframer.feed(&[b'a', IAC, IAC, b'b']), vec![b'a', 0xFF, b'b']);
    }

    #[tokio::test]
    async fn a_login_name_and_password_are_sent_when_configured() {
        let (server, client) = duplex_pair();
        let (_handle, _events) = start_telnet_stream(
            Box::new(client),
            Some("alice".to_string()),
            Some("secret".to_string()),
            80,
            24,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let (mut reader, _writer) = tokio::io::split(server);
        let mut got = vec![0u8; 15];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"alice\r\nsecret\r\n");
    }

    #[tokio::test]
    async fn the_server_closing_the_stream_is_reported_once_as_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        });
        let cfg = TelnetConnectConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            proxy: None,
            timeout: Duration::from_secs(5),
        };
        let session = TelnetSession::connect(cfg, None).await.unwrap();
        let (_handle, mut events) = session.open_stream(80, 24).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ended, TelnetEvent::Closed(_)));
        assert!(session.connection_lost());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn file_operations_are_refused_with_the_scheme_named() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(socket);
        });
        let cfg = TelnetConnectConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            proxy: None,
            timeout: Duration::from_secs(5),
        };
        let session = TelnetSession::connect(cfg, None).await.unwrap();
        assert_eq!(session.scheme(), ProtocolScheme::Telnet);
        for error in [
            session.pwd().await.unwrap_err(),
            session.list_dir("/").await.unwrap_err(),
            session.mkdir("/x").await.unwrap_err(),
            session.rename("a", "b").await.unwrap_err(),
            session.exec_command("ls").await.unwrap_err(),
        ] {
            assert!(matches!(
                error,
                ProtoError::UnsupportedCapability(_, ProtocolScheme::Telnet)
            ));
        }
        server.abort();
    }
}

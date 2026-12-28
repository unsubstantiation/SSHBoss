//! SSH graphics transport for the experimental built-in X2Go KDrive viewer.
//!
//! This opens the SSH graphics channel and provides an opt-in KDrive handshake.
//! Agent lifecycle, browser image decoding, and window creation are handled by
//! other modules.

use sshboss_platform::AsyncStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::kdrive_wire::{Decoder, Handshake, Message};
use crate::ssh::SshConnection;
use crate::x2go_control::{X2GoAgentGuard, X2GoDesktop, X2GoStartedSession};
use crate::ProtoError;

/// Opens the validated agent's graphics port on the SSH server's loopback.
///
/// `ssh` must be the authenticated destination connection on which `session`
/// was created, not a bastion or a newly constructed direct connection. That
/// preserves its host-key, proxy, and jump-host decisions. Failure is returned
/// to the caller; there is no direct TCP or external-viewer fallback. Dropping
/// the returned stream closes its SSH channel, but does not terminate the agent.
///
/// This primitive does not start an agent; the guarded session owner handles
/// startup and cleanup.
pub async fn open_graphics_stream(
    ssh: &SshConnection,
    session: &X2GoStartedSession,
) -> Result<Box<dyn AsyncStream>, ProtoError> {
    let stream = ssh.open_direct_tcpip_stream("127.0.0.1", session.graphics_port()).await?;
    Ok(Box::new(stream))
}

/// A negotiated graphics channel. The decoder retains any bytes received after
/// the server version, so a coalesced first frame is not lost.
pub struct KDriveChannel {
    pub stream: Box<dyn AsyncStream>,
    pub decoder: Decoder,
    pub server_version: u16,
}

/// Write the cookie and version, wait for the server's version, and send an
/// initial one-screen geometry. The timeout covers the entire exchange. Any
/// failure closes this channel by dropping it; it does not suspend or terminate
/// the remote X2Go agent. Callers must arrange lifecycle cleanup independently.
/// Do not call this on a direct TCP connection or before reliable cleanup exists.
pub async fn negotiate_kdrive(
    mut stream: Box<dyn AsyncStream>,
    cookie: &str,
    width: u16,
    height: u16,
    timeout: Duration,
) -> Result<KDriveChannel, ProtoError> {
    let mut handshake = Handshake::new(width, height)
        .map_err(|_| ProtoError::Transport("Invalid KDrive geometry.".into()))?;
    let hello = handshake.hello(cookie)
        .map_err(|_| ProtoError::Transport("Invalid KDrive session cookie.".into()))?;
    let exchange = async {
        stream.write_all(hello.bytes()).await
            .map_err(|_| ProtoError::Transport("Could not send KDrive handshake.".into()))?;
        stream.flush().await
            .map_err(|_| ProtoError::Transport("Could not flush KDrive handshake.".into()))?;
        drop(hello);
        let mut decoder = Decoder::new();
        let mut incoming = [0u8; 8192];
        let mut keepalives = 0u8;
        loop {
            if let Some(message) = decoder.next_message()
                .map_err(|_| ProtoError::Transport("Invalid KDrive handshake response.".into()))? {
                match message {
                    Message::ServerVersion(version) => {
                        let geometry = handshake.accept_version(version)
                            .map_err(|_| ProtoError::Transport("Unsupported KDrive server version.".into()))?;
                        stream.write_all(&geometry).await
                            .map_err(|_| ProtoError::Transport("Could not send KDrive geometry.".into()))?;
                        stream.flush().await
                            .map_err(|_| ProtoError::Transport("Could not flush KDrive geometry.".into()))?;
                        return Ok(KDriveChannel { stream, decoder, server_version: version });
                    }
                    Message::Keepalive if keepalives < 16 => keepalives += 1,
                    _ => return Err(ProtoError::Transport("Unexpected KDrive handshake response.".into())),
                }
            } else {
                let count = stream.read(&mut incoming).await
                    .map_err(|_| ProtoError::Transport("Could not read KDrive handshake.".into()))?;
                if count == 0 { return Err(ProtoError::Transport("KDrive graphics channel closed during handshake; an NX (nxagent) session cannot complete a KDrive handshake — the built-in viewer renders KDrive sessions only.".into())); }
                decoder.feed(&incoming[..count])
                    .map_err(|_| ProtoError::Transport("KDrive handshake response exceeded limits.".into()))?;
            }
        }
    };
    tokio::time::timeout(timeout, exchange).await
        .map_err(|_| ProtoError::Transport("KDrive handshake timed out.".into()))?
}

/// A graphics channel tied to the guard for the agent that created it.
/// Dropping this value closes both stream halves and schedules best-effort
/// termination via the guard. Explicit close reports termination errors.
pub struct GuardedKDriveSession {
    pub reader: KDriveReader,
    pub writer: KDriveWriter,
    agent: X2GoAgentGuard,
    desktop_started: bool,
}

impl GuardedKDriveSession {
    /// Attach only to the connection held by the agent guard, so a bastion or
    /// another host cannot be used for the cookie handshake. The caller must
    /// have obtained and guarded a validated startup response first; this does
    /// not start the agent or the remote desktop environment. On cancellation,
    /// guard drop schedules cleanup. On setup failure, cleanup is awaited.
    pub async fn attach(agent: X2GoAgentGuard, width: u16, height: u16, timeout: Duration) -> Result<Self, ProtoError> {
        let result = tokio::time::timeout(timeout, async {
            let ssh = agent.connection().ok_or_else(|| ProtoError::Transport("Missing X2Go SSH connection.".into()))?;
            let stream = open_graphics_stream(ssh.as_ref(), agent.session()).await?;
            negotiate_kdrive(stream, agent.session().cookie(), width, height, timeout).await
        }).await;
        match result {
            Ok(Ok(channel)) => {
                let (reader, writer) = channel.into_halves();
                Ok(Self { reader, writer, agent, desktop_started: false })
            }
            _ => {
                if agent.cleanup_after_failure().await.is_err() {
                    return Err(ProtoError::Transport("X2Go graphics setup failed and agent cleanup could not be confirmed.".into()));
                }
                Err(ProtoError::Transport("X2Go graphics setup failed; agent cleanup was requested.".into()))
            }
        }
    }

    /// Launch the selected desktop after the graphics handshake. This runs a
    /// fixed command over the same authenticated connection. Shell success is
    /// not proof that the background desktop actually started. If this future
    /// is cancelled or returns an error the owner must close the entire session.
    pub async fn start_desktop(&mut self, desktop: X2GoDesktop) -> Result<(), ProtoError> {
        self.start_desktop_with_command(desktop, None).await
    }

    /// Like [`start_desktop`](Self::start_desktop) with an optional validated
    /// custom desktop command ([`crate::x2go_control::validate_custom_command`])
    /// instead of the known desktop session name.
    pub async fn start_desktop_with_command(&mut self, desktop: X2GoDesktop, custom_command: Option<&str>) -> Result<(), ProtoError> {
        if self.desktop_started { return Err(ProtoError::Transport("X2Go desktop start was already requested.".into())); }
        self.desktop_started = true;
        let ssh = self.agent.connection().ok_or_else(|| ProtoError::Transport("Missing X2Go SSH connection.".into()))?;
        let command = self.agent.session().desktop_command_with(desktop, custom_command);
        let result = ssh.exec_command_bounded(&command, Duration::from_secs(15), 8192).await
            .map_err(|_| ProtoError::Transport("Could not start the X2Go desktop.".into()))?;
        if result.exit_code != Some(0) { return Err(ProtoError::Transport("Could not start the X2Go desktop.".into())); }
        Ok(())
    }

    /// Transfer ownership to a service bridge. The owner must keep the guard
    /// until both halves are dropped and then await its cleanup.
    pub fn into_parts(self) -> (KDriveReader, KDriveWriter, X2GoAgentGuard) {
        (self.reader, self.writer, self.agent)
    }

    pub async fn close(self) -> Result<(), ProtoError> {
        let Self { reader, writer, agent, .. } = self;
        drop(reader);
        drop(writer);
        agent.close().await
    }

    pub async fn suspend(self) -> Result<(), ProtoError> {
        let Self { reader, writer, agent, .. } = self;
        drop(reader);
        drop(writer);
        agent.suspend().await
    }
}

/// Translate parsed graphics and cursor messages into the viewer IPC contract,
/// and selections only when `allow_clipboard` is explicitly enabled. The caller
/// must keep this stream ordered and bound the number of queued replies. Screen
/// contents are sensitive: do not log the JSON or send it to another session.
/// Rootless window updates, UDP sideband notifications, and repeated
/// server-version announcements are ignored (the main-image frames keep
/// arriving over this channel).
pub fn viewer_message(
    message: Message,
    allow_clipboard: bool,
) -> Result<Option<serde_json::Value>, ProtoError> {
    use base64::Engine as _;
    use serde_json::json;
    let result = match message {
        Message::Frame(frame) => {
            let regions: Vec<_> = frame.regions.into_iter().map(|r| json!({
                "sourceId": r.source_id, "sourceX": r.source_x, "sourceY": r.source_y,
                "x": r.x, "y": r.y, "width": r.width, "height": r.height,
                "data": base64::engine::general_purpose::STANDARD.encode(&r.data),
            })).collect();
            json!({"type": "frame", "frame": {
                "width": frame.width, "height": frame.height, "x": frame.x, "y": frame.y,
                "cacheId": frame.cache_id, "windowId": frame.window_id, "regions": regions,
            }})
        }
        Message::DeletedFrames(ids) => json!({"type": "deleted-frames", "ids": ids}),
        Message::Cursor(cursor) => {
            if cursor.width == 0 || cursor.width > 256 || cursor.height == 0 || cursor.height > 256
                || cursor.data.len() > 256 * 256 * 4
            {
                return Ok(None);
            }
            let rgba_b64 = crate::kdrive_image::decode_kdrive_cursor_rgba(&cursor)
                .map(|rgba| base64::engine::general_purpose::STANDARD.encode(rgba));
            let mut cur_obj = json!({
                "serial": cursor.serial,
                "width": cursor.width,
                "height": cursor.height,
                "hotX": cursor.hot_x.min(cursor.width.saturating_sub(1)),
                "hotY": cursor.hot_y.min(cursor.height.saturating_sub(1)),
                "foreground": cursor.foreground,
                "background": cursor.background,
                "data": base64::engine::general_purpose::STANDARD.encode(&cursor.data),
            });
            if let Some(rgba) = rgba_b64 {
                cur_obj["rgba"] = json!(rgba);
            }
            json!({"type": "cursor", "cursor": cur_obj})
        }
        Message::DeletedCursors(ids) => json!({"type": "deleted-cursors", "ids": ids}),
        Message::Selection(sel) => {
            if !allow_clipboard {
                return Ok(None);
            }
            json!({"type": "selection", "selection": {
                "selection": sel.selection,
                "format": sel.format,
                "chunkSize": sel.chunk_size,
                "first": sel.first,
                "last": sel.last,
                "compressedSize": sel.compressed_size,
                "total": sel.total,
                "data": base64::engine::general_purpose::STANDARD.encode(&sel.data),
            }})
        }
        Message::DemandSelection(selection) => {
            if !allow_clipboard {
                return Ok(None);
            }
            json!({"type": "demand-selection", "selection": selection})
        }
        Message::Reinitialize => json!({"type": "reinitialize"}),
        Message::Keepalive => json!({"type": "keepalive"}),
        Message::Disconnect => json!({"type": "disconnect"}),
        // UDP is an optional acceleration sideband; frames keep arriving
        // over this TCP channel whether or not the server opens it, so an
        // open/failed notification must not end the session. Window updates
        // describe rootless windows this viewer does not composite; the
        // main-image frames keep arriving over the same channel, so they
        // are ignored rather than ending the session. A repeated server
        // version announcement is likewise informational only.
        Message::UdpOpen | Message::UdpFailed | Message::WindowUpdate(_)
        | Message::ServerVersion(_) => return Ok(None),
    };
    Ok(Some(result))
}

/// Ordered reader and writer halves of a negotiated graphics stream. The owner
/// must drop both on any failure or cancellation, and must terminate the remote
/// X2Go agent separately. They do not spawn tasks or start a remote session.
pub struct KDriveReader {
    stream: tokio::io::ReadHalf<Box<dyn AsyncStream>>,
    decoder: Decoder,
    closed: bool,
}

pub struct KDriveWriter {
    stream: tokio::io::WriteHalf<Box<dyn AsyncStream>>,
    closed: bool,
}

impl KDriveChannel {
    /// Preserve bytes read during negotiation while allowing writes to proceed
    /// independently of a reader waiting for the next server message.
    pub fn into_halves(self) -> (KDriveReader, KDriveWriter) {
        let (reader, writer) = tokio::io::split(self.stream);
        (KDriveReader { stream: reader, decoder: self.decoder, closed: false },
         KDriveWriter { stream: writer, closed: false })
    }
}

impl KDriveReader {
    /// Read the next message in wire order, including messages coalesced with
    /// the version response. Unknown or invalid wire data closes the reader;
    /// callers must not skip a message and continue rendering a stale screen.
    /// This returns compressed images, not decoded pixels. Clipboard and cursor
    /// payloads must not be logged or exposed without explicit authorization.
    pub async fn next_message(&mut self) -> Result<Message, ProtoError> {
        if self.closed { return Err(ProtoError::Transport("KDrive graphics reader is closed.".into())); }
        let mut incoming = [0u8; 8192];
        loop {
            match self.decoder.next_message() {
                // A repeated version announcement after the handshake is
                // informational (the reference client logs it and carries
                // on); it must not end an otherwise healthy stream.
                Ok(Some(Message::ServerVersion(_))) => continue,
                Ok(Some(message)) => {
                    if matches!(&message, Message::Disconnect) { self.closed = true; }
                    return Ok(message);
                }
                Err(_) => {
                    self.closed = true;
                    return Err(ProtoError::Transport("Invalid KDrive graphics message.".into()));
                }
                Ok(None) => {}
            }
            let count = match self.stream.read(&mut incoming).await {
                Ok(n) => n,
                Err(_) => {
                    self.closed = true;
                    return Err(ProtoError::Transport("Could not read KDrive graphics channel.".into()));
                }
            };
            if count == 0 {
                self.closed = true;
                return Err(ProtoError::Transport("KDrive graphics channel closed.".into()));
            }
            if self.decoder.feed(&incoming[..count]).is_err() {
                self.closed = true;
                return Err(ProtoError::Transport("KDrive graphics input exceeded limits.".into()));
            }
        }
    }
}

impl KDriveWriter {
    /// Write exactly one client event. The owner must serialize calls and only
    /// provide protocol-validated events. If this future is cancelled midway,
    /// discard both halves: a partially written packet cannot be resynchronized.
    /// A bounded timeout covers both the write and flush.
    pub async fn write_event(&mut self, event: &[u8; crate::kdrive_wire::CLIENT_EVENT_SIZE], timeout: Duration) -> Result<(), ProtoError> {
        if self.closed { return Err(ProtoError::Transport("KDrive graphics writer is closed.".into())); }
        let write = async {
            self.stream.write_all(event).await?;
            self.stream.flush().await
        };
        match tokio::time::timeout(timeout, write).await {
            Ok(Ok(())) => Ok(()),
            _ => {
                self.closed = true;
                Err(ProtoError::Transport("Could not write KDrive graphics event.".into()))
            }
        }
    }

    /// Write an opt-in UTF-8 text clipboard selection packet (KDrive event 9).
    pub async fn write_selection(&mut self, selection: u32, text: &[u8], timeout: Duration) -> Result<(), ProtoError> {
        const MAX_CLIPBOARD_WRITE: usize = 64 * 1024;
        if self.closed {
            return Err(ProtoError::Transport("KDrive graphics writer is closed.".into()));
        }
        if selection > 1 || text.len() > MAX_CLIPBOARD_WRITE {
            return Err(ProtoError::Transport("Invalid KDrive clipboard selection.".into()));
        }
        let len = text.len() as u32;
        let mut header = [0u8; crate::kdrive_wire::CLIENT_EVENT_SIZE];
        header[0..4].copy_from_slice(&9u32.to_le_bytes());
        header[4..8].copy_from_slice(&selection.to_le_bytes());
        header[8..12].copy_from_slice(&0u32.to_le_bytes()); // format 0 = UTF-8 text
        header[12..16].copy_from_slice(&len.to_le_bytes());
        header[16..20].copy_from_slice(&1u32.to_le_bytes()); // first
        header[20..24].copy_from_slice(&1u32.to_le_bytes()); // last
        header[24..28].copy_from_slice(&0u32.to_le_bytes()); // uncompressed
        header[28..32].copy_from_slice(&len.to_le_bytes()); // total
        let write = async {
            self.stream.write_all(&header).await?;
            if !text.is_empty() {
                self.stream.write_all(text).await?;
            }
            self.stream.flush().await
        };
        match tokio::time::timeout(timeout, write).await {
            Ok(Ok(())) => Ok(()),
            _ => {
                self.closed = true;
                Err(ProtoError::Transport("Could not write KDrive clipboard selection.".into()))
            }
        }
    }
}


/// Handle for a running NX tunnel (see [`serve_nx_tunnel`]). Aborts the
/// accept loop on drop; per-connection pumps end when the local peer
/// (nxproxy) disconnects, which the owner should arrange first.
pub struct NxTunnelHandle {
    task: tokio::task::JoinHandle<()>,
}

impl NxTunnelHandle {
    pub fn abort(&self) {
        self.task.abort();
    }
}

impl Drop for NxTunnelHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Candidate local ports for the NX tunnel, mirroring x2goclient: the
/// graphics port + 1000, skipping the session's sound/filesystem ports.
fn nx_local_port_candidates(graphics_port: u16, sound_port: u16, fs_port: u16) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut candidate = u32::from(graphics_port) + 1000;
    while ports.len() < 200 && candidate <= u32::from(u16::MAX) {
        let port = candidate as u16;
        if port != 0 && port != sound_port && port != fs_port {
            ports.push(port);
        }
        candidate += 1;
    }
    ports
}

/// Binds `127.0.0.1:<graphics_port + 1000>` (first free candidate) and pumps
/// every accepted connection over its own SSH direct-tcpip channel to the
/// agent's graphics port on the server's loopback. This is the forwarding
/// a local `nxproxy` in client mode expects: it connects to
/// `localhost:<local_port>` with the session cookie, and nxagent accepts on
/// the server side. Returns the handle and the bound local port.
pub async fn serve_nx_tunnel(
    ssh: Arc<SshConnection>,
    graphics_port: u16,
    sound_port: u16,
    fs_port: u16,
) -> Result<(NxTunnelHandle, u16), ProtoError> {
    let mut listener = None;
    let mut local_port = 0;
    for candidate in nx_local_port_candidates(graphics_port, sound_port, fs_port) {
        match tokio::net::TcpListener::bind(("127.0.0.1", candidate)).await {
            Ok(bound) => {
                listener = Some(bound);
                local_port = candidate;
                break;
            }
            Err(_) => continue,
        }
    }
    let Some(listener) = listener else {
        return Err(ProtoError::Transport(
            "Could not bind a local port for the NX session tunnel.".into(),
        ));
    };
    let task = tokio::spawn(async move {
        loop {
            let (mut tcp, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let ssh = Arc::clone(&ssh);
            tokio::spawn(async move {
                if let Ok(mut channel) =
                    ssh.open_direct_tcpip_stream("127.0.0.1", graphics_port).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut channel).await;
                }
            });
        }
    });
    Ok((NxTunnelHandle { task }, local_port))
}

/// Validates a path for embedding in nxproxy's comma-separated option
/// syntax: separators or newlines would silently rewrite the options.
fn nx_option_path(path: &Path) -> Result<String, &'static str> {
    let text = path.to_str().ok_or("Invalid NX proxy path.")?;
    if text.is_empty() || text.bytes().any(|b| matches!(b, b',' | b'\n' | b'\r' | 0)) {
        return Err("Invalid NX proxy path.");
    }
    Ok(text.to_string())
}

/// Builds the client-mode options file content nxproxy expects, in the
/// exact shape x2goclient writes: root/connect/cookie/port/errors plus the
/// display suffix. The cookie is the session secret from the agent reply;
/// the resulting text must never be logged.
pub fn nxproxy_options_content(
    root: &Path,
    session_dir: &Path,
    cookie: &str,
    local_port: u16,
    display: u16,
) -> Result<String, &'static str> {
    if cookie.len() != 32 || !cookie.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid X2Go session cookie.");
    }
    if local_port == 0 || display == 0 {
        return Err("Invalid NX proxy port or display.");
    }
    Ok(format!(
        "nx/nx,root={},connect=localhost,cookie={},port={},errors={}/sessions:{}",
        nx_option_path(root)?,
        cookie,
        local_port,
        nx_option_path(session_dir)?,
        display
    ))
}

/// Builds the `-S` session argument: `nx/nx,options=<file>:<display>`.
pub fn nxproxy_session_argument(options_path: &Path, display: u16) -> Result<String, &'static str> {
    if display == 0 {
        return Err("Invalid NX proxy display.");
    }
    Ok(format!(
        "nx/nx,options={}:{}",
        nx_option_path(options_path)?,
        display
    ))
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use crate::kdrive_wire::{SERVER_HEADER_SIZE, CLIENT_EVENT_SIZE};

    const COOKIE: &str = "0123456789abcdef0123456789abcdef";

    fn server_header(kind: u32, version: u16) -> [u8; SERVER_HEADER_SIZE] {
        let mut h = [0u8; SERVER_HEADER_SIZE];
        h[..4].copy_from_slice(&kind.to_le_bytes());
        h[4..6].copy_from_slice(&version.to_le_bytes());
        h
    }

    #[test]
    fn viewer_contract_encodes_graphics_but_no_clipboard_unless_allowed() {
        use crate::kdrive_wire::{Frame, Region, Selection};
        let frame = Frame { width: 2, height: 1, x: -1, y: -1, cache_id: 0, window_id: 0,
            regions: vec![Region { source_id: 0, source_x: 0, source_y: 0, x: 0, y: 0,
                width: 2, height: 1, data: vec![1, 2, 3] }] };
        let value = viewer_message(Message::Frame(frame), false).unwrap().unwrap();
        assert_eq!(value["type"], "frame");
        assert_eq!(value["frame"]["cacheId"], 0);
        assert_eq!(value["frame"]["regions"][0]["data"], "AQID");
        let selection = Selection { selection: 0, format: 0, chunk_size: 1, first: true, last: true,
            compressed_size: 0, total: 1, data: vec![42] };
        assert!(viewer_message(Message::Selection(selection), false).unwrap().is_none());
        assert!(viewer_message(Message::DemandSelection(0), false).unwrap().is_none());
        // UDP sideband notifications and rootless window updates are
        // optional hints: the TCP channel carries every main-image frame
        // either way, so they are ignored rather than ending the session.
        assert!(viewer_message(Message::WindowUpdate(vec![]), false).unwrap().is_none());
        assert!(viewer_message(Message::UdpOpen, false).unwrap().is_none());
        assert!(viewer_message(Message::UdpFailed, false).unwrap().is_none());
    }

    #[tokio::test]
    async fn split_preserves_buffered_messages_and_orders_subsequent_reads() {
        let (client, mut server) = tokio::io::duplex(1024);
        let mut decoder = Decoder::new();
        decoder.feed(&server_header(9, 0)).unwrap(); // keepalive buffered during handshake
        let channel = KDriveChannel { stream: Box::new(client), decoder, server_version: 8 };
        let (mut reader, _writer) = channel.into_halves();
        assert!(matches!(reader.next_message().await.unwrap(), Message::Keepalive));
        let disconnect = server_header(10, 0);
        server.write_all(&disconnect[..17]).await.unwrap();
        server.write_all(&disconnect[17..]).await.unwrap();
        assert!(matches!(reader.next_message().await.unwrap(), Message::Disconnect));
        assert!(reader.next_message().await.is_err());
    }

    #[tokio::test]
    async fn writing_is_independent_of_a_reader_waiting_for_input() {
        let (client, mut server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (mut reader, mut writer) = channel.into_halves();
        let expected = [42u8; CLIENT_EVENT_SIZE];
        let peer = tokio::spawn(async move {
            let mut sent = [0; CLIENT_EVENT_SIZE];
            server.read_exact(&mut sent).await.unwrap();
            assert_eq!(sent, [42u8; CLIENT_EVENT_SIZE]);
            server.write_all(&server_header(9, 0)).await.unwrap();
        });
        let (message, sent) = tokio::join!(reader.next_message(), writer.write_event(&expected, Duration::from_secs(2)));
        assert!(matches!(message.unwrap(), Message::Keepalive));
        assert!(sent.is_ok());
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_version_messages_are_skipped_and_malformed_input_fails_closed() {
        // A repeated ServerVersion after the handshake is informational: the
        // reader skips it and delivers the following message.
        let (client, mut server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (mut reader, _writer) = channel.into_halves();
        server.write_all(&server_header(5, 8)).await.unwrap();
        server.write_all(&server_header(9, 0)).await.unwrap();
        assert!(matches!(reader.next_message().await.unwrap(), Message::Keepalive));

        // Malformed wire data still closes the reader permanently.
        let (client, mut server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (mut reader, _writer) = channel.into_halves();
        server.write_all(&server_header(0xffffffff, 0)).await.unwrap();
        assert!(reader.next_message().await.is_err());
        assert!(reader.next_message().await.is_err());
    }

    #[tokio::test]
    async fn failed_write_permanently_closes_writer() {
        let (client, server) = tokio::io::duplex(64);
        drop(server);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (_reader, mut writer) = channel.into_halves();
        let event = [0u8; CLIENT_EVENT_SIZE];
        assert!(writer.write_event(&event, Duration::from_secs(1)).await.is_err());
        assert!(writer.write_event(&event, Duration::from_secs(1)).await.is_err());
    }

    #[tokio::test]
    async fn exchanges_handshake_and_keeps_coalesced_messages() {
        let (client, mut server) = tokio::io::duplex(1024);
        let peer = tokio::spawn(async move {
            let mut hello = [0; 32 + CLIENT_EVENT_SIZE];
            server.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello[..32], COOKIE.as_bytes());
            assert_eq!(&hello[32..40], &[10, 0, 0, 0, 3, 0, 1, 0]);
            server.write_all(&server_header(9, 0)).await.unwrap();
            let bytes = [server_header(5, 8), server_header(7, 0)].concat();
            server.write_all(&bytes).await.unwrap();
            let mut geometry = [0; CLIENT_EVENT_SIZE];
            server.read_exact(&mut geometry).await.unwrap();
            assert_eq!(&geometry[..13], &[7, 0, 0, 0, 0, 5, 208, 2, 0, 0, 5, 208, 2]);
            server
        });
        let mut conn = negotiate_kdrive(Box::new(client), COOKIE, 1280, 720, Duration::from_secs(2)).await.unwrap();
        assert_eq!(conn.server_version, 8);
        // The version and next message may be coalesced, or the transport may
        // split them; either way no post-version bytes are discarded.
        let mut bytes = [0; 128];
        loop {
            if let Some(message) = conn.decoder.next_message().unwrap() {
                assert!(matches!(message, Message::Reinitialize));
                break;
            }
            let count = conn.stream.read(&mut bytes).await.unwrap();
            assert_ne!(count, 0);
            conn.decoder.feed(&bytes[..count]).unwrap();
        }
        drop(peer.await.unwrap());
    }

    #[tokio::test]
    async fn rejects_old_wrong_and_silent_servers_without_fallback() {
        for (reply, expected) in [
            (Some(server_header(5, 6)), "Unsupported"),
            (Some(server_header(7, 0)), "Unexpected"),
            (None, "timed out"),
        ] {
            let (client, mut server) = tokio::io::duplex(1024);
            let peer = tokio::spawn(async move {
                let mut hello = [0; 32 + CLIENT_EVENT_SIZE];
                server.read_exact(&mut hello).await.unwrap();
                if let Some(bytes) = reply { server.write_all(&bytes).await.unwrap(); }
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
            let result = negotiate_kdrive(Box::new(client), COOKIE, 800, 600, Duration::from_millis(500)).await;
            match result {
                Ok(_) => panic!("unexpected successful handshake"),
                Err(error) => assert!(format!("{error}").contains(expected)),
            }
            peer.abort();
        }
    }

    #[tokio::test]
    async fn extended_viewer_message_gates_clipboard_and_writes_selection() {
        let cursor = crate::kdrive_wire::Cursor {
            foreground: [0xff, 0xff, 0xff],
            background: [0x00, 0x00, 0x00],
            width: 2,
            height: 2,
            hot_x: 1,
            hot_y: 1,
            serial: 7,
            data: vec![0xff; 16],
        };
        let cur_json = viewer_message(Message::Cursor(cursor), false)
            .unwrap()
            .expect("cursor forwarded");
        assert_eq!(cur_json["type"], "cursor");
        assert_eq!(cur_json["cursor"]["serial"], 7);

        let make_sel = || crate::kdrive_wire::Selection {
            selection: 1,
            format: 0,
            chunk_size: 5,
            first: true,
            last: true,
            compressed_size: 0,
            total: 5,
            data: b"hello".to_vec(),
        };
        assert!(viewer_message(Message::Selection(make_sel()), false)
            .unwrap()
            .is_none());
        let sel_json = viewer_message(Message::Selection(make_sel()), true)
            .unwrap()
            .expect("selection forwarded when opted in");
        assert_eq!(sel_json["type"], "selection");
        assert_eq!(sel_json["selection"]["format"], 0);

        assert!(viewer_message(Message::DemandSelection(1), false)
            .unwrap()
            .is_none());
        let demand_json = viewer_message(Message::DemandSelection(1), true)
            .unwrap()
            .expect("demand-selection forwarded when opted in");
        assert_eq!(demand_json["type"], "demand-selection");

        let (client, mut server) = tokio::io::duplex(256);
        let channel = KDriveChannel {
            stream: Box::new(client),
            decoder: Decoder::new(),
            server_version: 8,
        };
        let (_reader, mut writer) = channel.into_halves();
        writer
            .write_selection(1, b"clip-test", Duration::from_secs(1))
            .await
            .expect("write selection");
        let mut wire = vec![0u8; CLIENT_EVENT_SIZE + 9];
        server.read_exact(&mut wire).await.unwrap();
        assert_eq!(u32::from_le_bytes(wire[0..4].try_into().unwrap()), 9);
        assert_eq!(&wire[CLIENT_EVENT_SIZE..], b"clip-test");
    }

    #[test]
    fn nxproxy_options_match_x2goclient_shape() {
        let content = nxproxy_options_content(
            Path::new("/home/alice/.sshboss-nx"),
            Path::new("/home/alice/.sshboss-nx/S-alice-50-1_stD"),
            "0123456789abcdef0123456789abcdef",
            31001,
            50,
        )
        .unwrap();
        assert_eq!(
            content,
            "nx/nx,root=/home/alice/.sshboss-nx,connect=localhost,cookie=0123456789abcdef0123456789abcdef,port=31001,errors=/home/alice/.sshboss-nx/S-alice-50-1_stD/sessions:50"
        );
        assert_eq!(
            nxproxy_session_argument(Path::new("/home/alice/.sshboss-nx/S-alice-50-1_stD/options"), 50).unwrap(),
            "nx/nx,options=/home/alice/.sshboss-nx/S-alice-50-1_stD/options:50"
        );
    }

    #[test]
    fn nxproxy_builders_reject_unsafe_inputs() {
        let root = Path::new("/tmp/nx");
        assert!(nxproxy_options_content(root, root, "not-a-cookie", 31001, 50).is_err());
        assert!(nxproxy_options_content(root, root, "0123456789abcdef0123456789abcdef", 0, 50).is_err());
        assert!(nxproxy_options_content(root, root, "0123456789abcdef0123456789abcdef", 31001, 0).is_err());
        assert!(nxproxy_options_content(Path::new("/tmp/a,b"), root, "0123456789abcdef0123456789abcdef", 31001, 50).is_err());
        assert!(nxproxy_options_content(Path::new("/tmp/a\nb"), root, "0123456789abcdef0123456789abcdef", 31001, 50).is_err());
        assert!(nxproxy_session_argument(Path::new("/tmp/a,b/options"), 50).is_err());
        assert!(nxproxy_session_argument(Path::new("/tmp/options"), 0).is_err());
    }

    #[test]
    fn nx_local_ports_offset_and_skip_session_ports() {
        let ports = nx_local_port_candidates(30001, 31000, 31002);
        assert_eq!(&ports[..3], &[31001, 31003, 31004]);
        assert!(!ports.contains(&31000) && !ports.contains(&31002));
        assert!(nx_local_port_candidates(65500, 0, 0).is_empty());
    }
}

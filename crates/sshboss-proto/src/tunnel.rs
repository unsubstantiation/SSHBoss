//! SSH jump-host (`direct-tcpip`) tunnel and loopback SOCKS5h relay for non-SSH
//! destinations (FTP/FTPS/WebDAV/S3).

use std::sync::Arc;

use rand::TryRng;
use subtle::ConstantTimeEq;
use russh::client;
use russh::ChannelStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

use crate::proxy::parse_socks5_connect_request;
use crate::ssh::{SshConnectConfig, SshConnection};
use crate::ProtoError;

/// Active loopback SOCKS5h relay forwarding every accepted `CONNECT` over a
/// fresh `direct-tcpip` channel on an authenticated bastion `SshConnection`.
pub struct Socks5JumpRelay {
    local_port: u16,
    password: String,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl Socks5JumpRelay {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Credentials are generated per relay and stay in the client process.
    pub fn proxy_config(&self) -> crate::proxy::ProxyConfig {
        let mut proxy = crate::proxy::ProxyConfig::socks5_loopback(self.local_port);
        proxy.username = Some("sshboss".to_string());
        proxy.password = Some(self.password.clone());
        proxy
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
    }
}

/// Authenticated SSH jump-host (bastion) session capable of opening private
/// in-memory `direct-tcpip` streams (for SFTP/SCP/SSH) or a loopback-only
/// SOCKS5h relay (for FTP/FTPS/WebDAV/S3).
type TunnelWatchSignal = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

pub struct SshJumpTunnel {
    ssh: Arc<SshConnection>,
    watcher_thread: std::sync::Mutex<Option<(TunnelWatchSignal, std::thread::JoinHandle<()>)>>,
}

impl SshJumpTunnel {
    pub async fn connect(mut bastion_cfg: SshConnectConfig) -> Result<Self, ProtoError> {
        let mut chain = std::mem::take(&mut bastion_cfg.prior_hops);
        if !chain.is_empty() {
            // Do not silently discard a proxy supplied on an individual hop.
            // The session-level proxy is the only supported proxy in this form.
            if chain.iter().any(|hop| hop.proxy.as_ref().is_some_and(|p| p.kind != crate::proxy::ProxyKind::None)) {
                return Err(ProtoError::Transport("Individual SSH jumps cannot specify a client proxy when a jump chain is configured.".to_string()));
            }
            chain[0].proxy = bastion_cfg.proxy.take();
        }
        chain.push(bastion_cfg);
        Self::connect_chain(chain).await
    }

    /// Authenticate each hop in order, retaining every SSH transport until the
    /// tunnel closes. Later hops are reached only through direct-tcpip on the
    /// immediately preceding hop; no failed hop is retried over direct TCP.
    pub async fn connect_chain(mut hops: Vec<SshConnectConfig>) -> Result<Self, ProtoError> {
        if hops.is_empty() || hops.len() > 8 {
            return Err(ProtoError::Transport("An SSH jump chain requires between one and eight hosts.".to_string()));
        }
        if hops.iter().any(|hop| !hop.prior_hops.is_empty()) {
            return Err(ProtoError::Transport("Nested SSH jump configurations are not supported.".to_string()));
        }
        if hops.iter().skip(1).any(|hop| hop.proxy.as_ref().is_some_and(|p| p.kind != crate::proxy::ProxyKind::None)) {
            return Err(ProtoError::Transport("Only the first SSH jump may use a client proxy.".to_string()));
        }
        let hop_count = hops.len();
        let mut established: Vec<SshConnection> = Vec::with_capacity(hop_count);
        for (index, mut cfg) in hops.drain(..).enumerate() {
            cfg.role = "tunnel".to_string();
            let result = if index == 0 {
                SshConnection::connect(&cfg).await
            } else {
                match established.last().expect("previous jump exists").open_direct_tcpip_stream(&cfg.host, cfg.port).await {
                    Ok(stream) => SshConnection::connect_over_stream(&cfg, stream).await,
                    Err(error) => Err(error),
                }
            };
            match result {
                Ok(conn) => established.push(conn),
                Err(error) => {
                    for conn in established.iter().rev() { let _ = conn.disconnect().await; }
                    return Err(match error {
                        // A preceding hop has its own explicit pin, not the
                        // final tunnel's GUI approval slot. Never offer an
                        // approval that could update the wrong host's key.
                        ProtoError::HostKeyChallengeRequired { host, port, fingerprint, .. } if index + 1 < hop_count =>
                            ProtoError::Transport(format!("SSH jump {} ({host}:{port}) host key does not match its configured pin. Observed {fingerprint}; verify it independently before updating that jump.", index + 1)),
                        ProtoError::HostKeyChallengeRequired { .. } | ProtoError::WeakHostKeyPolicy(_) => error,
                        other => ProtoError::Transport(format!("SSH jump {}: {other}", index + 1)),
                    });
                }
            }
        }
        let mut ssh = established.pop().expect("nonempty jump chain");
        ssh.attach_jump_parents(established);
        let sig: TunnelWatchSignal =
            Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let sig_bg = Arc::clone(&sig);
        let handle = std::thread::Builder::new()
            .name("sshboss-tunnel".to_string())
            .spawn(move || {
                let (lock, cvar) = &*sig_bg;
                if let Ok(mut done) = lock.lock() {
                    while !*done {
                        let Ok(next) = cvar.wait(done) else {
                            break;
                        };
                        done = next;
                    }
                }
            })
            .ok()
            .map(|jh| (sig, jh));
        Ok(Self {
            ssh: Arc::new(ssh),
            watcher_thread: std::sync::Mutex::new(handle),
        })
    }

    fn stop_watcher(&self) {
        if let Ok(mut guard) = self.watcher_thread.lock() {
            if let Some((sig, jh)) = guard.take() {
                let (lock, cvar) = &*sig;
                if let Ok(mut done) = lock.lock() {
                    *done = true;
                    cvar.notify_all();
                }
                let _ = jh.join();
            }
        }
    }

    pub fn observed_fingerprint(&self) -> &str {
        self.ssh.observed_fingerprint()
    }

    /// The returned endpoint retains its preceding SSH transports.
    pub fn connection(&self) -> Arc<SshConnection> {
        Arc::clone(&self.ssh)
    }

    /// Opens an in-memory `direct-tcpip` stream to `dest_host:dest_port` with
    /// zero listening TCP sockets when `local_port == 0`. If `local_port > 0`,
    /// binds `127.0.0.1:<local_port>` for that single connection so local
    /// firewall rules naming `TunnelLocalPortNumber` observe it.
    pub async fn open_destination_stream(
        &self,
        dest_host: &str,
        dest_port: u16,
        local_port: u16,
    ) -> Result<Box<dyn sshboss_platform::AsyncStream>, ProtoError> {
        if local_port == 0 {
            let stream: ChannelStream<client::Msg> =
                self.ssh.open_direct_tcpip_stream(dest_host, dest_port).await?;
            return Ok(Box::new(stream));
        }

        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| {
                ProtoError::Transport(format!(
                    "Cannot listen on the tunnel local port 127.0.0.1:{local_port}: {e}"
                ))
            })?;
        let bound_addr = listener.local_addr().map_err(|e| {
            ProtoError::Transport(format!("Failed to read local tunnel address: {e}"))
        })?;
        // Reserve the client's source port before accepting. A different local
        // process must not win the accept race and receive the SSH stream.
        let socket = tokio::net::TcpSocket::new_v4().map_err(|e| ProtoError::Transport(e.to_string()))?;
        socket.bind("127.0.0.1:0".parse().expect("loopback address"))
            .map_err(|e| ProtoError::Transport(e.to_string()))?;
        let expected_peer = socket.local_addr().map_err(|e| ProtoError::Transport(e.to_string()))?;
        let ssh = Arc::clone(&self.ssh);
        let target_host = dest_host.to_string();
        tokio::spawn(async move {
            let accept_client = async {
                loop {
                    let (accepted, peer) = listener.accept().await?;
                    if peer == expected_peer { return Ok::<_, std::io::Error>(accepted); }
                }
            };
            if let Ok(Ok(mut accepted)) = tokio::time::timeout(std::time::Duration::from_secs(10), accept_client).await {
                drop(listener);
                if let Ok(mut remote) = ssh.open_direct_tcpip_stream(&target_host, dest_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut accepted, &mut remote).await;
                }
            }
        });
        let client_sock = socket.connect(bound_addr).await.map_err(|e| {
            ProtoError::Transport(format!("Failed to connect local jump port: {e}"))
        })?;
        let _ = client_sock.set_nodelay(true);
        Ok(Box::new(client_sock))
    }

    /// Starts a loopback-only (`127.0.0.1`) SOCKS5h listener whose `CONNECT`
    /// requests each open a fresh `direct-tcpip` channel on the jump host.
    pub async fn start_socks5_relay(&self, local_port: u16) -> Result<Socks5JumpRelay, ProtoError> {
        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| {
                ProtoError::Transport(format!(
                    "Cannot listen on the tunnel local port 127.0.0.1:{local_port}: {e}"
                ))
            })?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| ProtoError::Transport(format!("SOCKS5 local_addr failed: {e}")))?
            .port();

        let mut random = [0u8; 32];
        rand::rngs::SysRng.try_fill_bytes(&mut random).map_err(|e| ProtoError::Transport(format!("Secure randomness unavailable: {e}")))?;
        let password = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let relay_password = Arc::new(password.clone());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let ssh = Arc::clone(&self.ssh);

        let accept_task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        // Bound unauthenticated clients and handshake lifetime.
                        if clients.len() >= 128 { continue; }
                        let ssh_conn = Arc::clone(&ssh);
                        let password = Arc::clone(&relay_password);
                        clients.spawn(async move {
                            let _ = handle_socks5_jump_client(stream, ssh_conn, &password).await;
                        });
                    }
                }
            }
            clients.abort_all();
            while clients.join_next().await.is_some() {}
        });

        Ok(Socks5JumpRelay {
            local_port: actual_port,
            password,
            shutdown_tx,
            accept_task,
        })
    }

    pub async fn close(&self) -> Result<(), ProtoError> {
        let res = self.ssh.disconnect().await;
        self.stop_watcher();
        res
    }
}

/// Disconnects a protocol client's destination SSH connection and then closes
/// its optional jump tunnel, returning the disconnect result.
pub(crate) async fn close_ssh_and_jump(
    ssh: &SshConnection,
    jump_tunnel: &Option<Arc<SshJumpTunnel>>,
) -> Result<(), ProtoError> {
    let res = ssh.disconnect().await;
    close_jump(jump_tunnel).await;
    res
}

/// Closes the jump tunnel a protocol client holds, if any. SSH-based clients
/// (SCP, SFTP) tear down only this part.
pub async fn close_jump(jump_tunnel: &Option<Arc<SshJumpTunnel>>) {
    if let Some(jump) = jump_tunnel {
        let _ = jump.close().await;
    }
}

/// Tears down the SOCKS5 relay and then the jump tunnel that relay-based
/// clients (S3, WebDAV, FTP) hold on close.
pub async fn close_relay_and_jump(
    socks_relay: &Mutex<Option<Socks5JumpRelay>>,
    jump_tunnel: &Option<Arc<SshJumpTunnel>>,
) {
    if let Some(relay) = socks_relay.lock().await.take() {
        relay.stop().await;
    }
    close_jump(jump_tunnel).await;
}

/// Starts the SSH jump host's SOCKS relay used by non-SSH protocols.
pub async fn connect_socks5_jump_relay(
    tunnel_cfg: Option<&SshConnectConfig>,
    tunnel_local_port: u16,
) -> Result<(Option<Arc<SshJumpTunnel>>, Option<Socks5JumpRelay>), ProtoError> {
    let Some(tunnel_cfg) = tunnel_cfg else {
        return Ok((None, None));
    };
    let jump = Arc::new(SshJumpTunnel::connect(tunnel_cfg.clone()).await?);
    let relay = jump.start_socks5_relay(tunnel_local_port).await?;
    Ok((Some(jump), Some(relay)))
}

/// Connects to an SSH destination directly or through an authenticated jump host.
/// Failed destination setup closes the jump transport before returning its error.
pub async fn connect_ssh_with_optional_jump(
    dest_cfg: &SshConnectConfig,
    tunnel_cfg: Option<&SshConnectConfig>,
    tunnel_local_port: u16,
) -> Result<(Arc<SshConnection>, Option<Arc<SshJumpTunnel>>), ProtoError> {
    let Some(tunnel_cfg) = tunnel_cfg else {
        return Ok((Arc::new(SshConnection::connect(dest_cfg).await?), None));
    };
    let jump = Arc::new(SshJumpTunnel::connect(tunnel_cfg.clone()).await?);
    let stream = match jump
        .open_destination_stream(&dest_cfg.host, dest_cfg.port, tunnel_local_port)
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let _ = jump.close().await;
            return Err(error);
        }
    };
    let connection = match SshConnection::connect_over_stream(dest_cfg, stream).await {
        Ok(connection) => connection,
        Err(error) => {
            let _ = jump.close().await;
            return Err(error);
        }
    };
    Ok((Arc::new(connection), Some(jump)))
}

impl Drop for SshJumpTunnel {
    fn drop(&mut self) {
        self.stop_watcher();
    }
}

async fn authenticate_jump_client<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    password: &str,
) -> Result<(), ProtoError> {
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    if greet[0] != 0x05 || greet[1] == 0 {
        return Err(ProtoError::Transport("Invalid SOCKS5 greeting.".to_string()));
    }
    let mut methods = vec![0u8; greet[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    if !methods.contains(&0x02) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err(ProtoError::Transport("Jump relay requires authentication.".to_string()));
    }
    stream.write_all(&[0x05, 0x02]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    if header[0] != 1 || header[1] == 0 { return Err(ProtoError::Transport("Invalid jump relay authentication.".into())); }
    let mut user = vec![0u8; header[1] as usize];
    stream.read_exact(&mut user).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut supplied = zeroize::Zeroizing::new(vec![0u8; len[0] as usize]);
    stream.read_exact(&mut supplied).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let accepted = user.as_slice().ct_eq(b"sshboss").unwrap_u8() == 1
        && supplied.as_slice().ct_eq(password.as_bytes()).unwrap_u8() == 1;
    stream.write_all(&[1, if accepted { 0 } else { 1 }]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    if !accepted { return Err(ProtoError::Transport("Jump relay authentication failed.".into())); }
    Ok(())
}

async fn handle_socks5_jump_client(
    mut stream: TcpStream,
    ssh: Arc<SshConnection>,
    password: &str,
) -> Result<(), ProtoError> {
    tokio::time::timeout(std::time::Duration::from_secs(10), authenticate_jump_client(&mut stream, password))
        .await.map_err(|_| ProtoError::Transport("Jump relay authentication timed out.".into()))??;
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut req = Vec::from(hdr);
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            stream
                .read_exact(&mut dlen)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.push(dlen[0]);
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(ProtoError::Transport("Unsupported SOCKS5 ATYP.".to_string()));
        }
    }

    let (dest_host, dest_port) = match parse_socks5_connect_request(&req) {
        Ok(target) => target,
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    match ssh.open_direct_tcpip_stream(&dest_host, dest_port).await {
        Ok(mut channel_stream) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut channel_stream).await;
            Ok(())
        }
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

}

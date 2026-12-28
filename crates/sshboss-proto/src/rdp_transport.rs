//! Destination-bound streams for the in-app RDP connector.
//!
//! RDP negotiation must run on the returned stream before the TLS upgrade.
//! This module does not implement the RDP protocol or launch a viewer.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use sshboss_platform::AsyncStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::ssh::SshConnection;
use crate::ProtoError;

/// The SSH connection must already be authenticated and host-key verified.
/// There is deliberately no direct fallback when an SSH channel fails.
pub enum RdpRoute {
    Direct,
    Ssh(Arc<SshConnection>),
}

/// A stream bound to the original destination identity. When using SSH, the
/// authenticated connection remains alive as long as this stream does.
pub struct RdpStream {
    stream: Box<dyn AsyncStream>,
    server_name: String,
    /// Socket address of the connected TCP peer; only set for direct
    /// routes. The multitransport UDP sideband dials this exact peer, so
    /// an SSH-channel stream (whose bytes do not travel directly to the
    /// server) reports `None` and never advertises UDP.
    peer_addr: Option<std::net::SocketAddr>,
    _ssh: Option<Arc<SshConnection>>,
}

impl RdpStream {
    /// Identity to pass to the RDP TLS and authentication layers, even when
    /// the bytes travel over an SSH channel.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The connected TCP peer's socket address on direct routes; `None`
    /// when the stream travels over an SSH channel.
    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer_addr
    }
}

/// Connect directly or open a direct-tcpip channel over the supplied SSH
/// connection. DNS and channel opening are bounded by `timeout`. Dropping the
/// future cancels setup; dropping the resulting stream closes the connection or
/// SSH channel. The host must be a DNS name or a bare IP address, not a URL or
/// an SSH tunnel's loopback endpoint substituted for the real RDP identity.
pub async fn connect(host: &str, port: u16, route: RdpRoute, timeout: Duration) -> Result<RdpStream, ProtoError> {
    if port == 0 || host.is_empty() || host.trim() != host || host.contains('*') ||
        ServerName::try_from(host.to_string()).is_err()
    {
        return Err(ProtoError::Transport("Invalid RDP destination.".into()));
    }
    let (stream, ssh, peer_addr): (Box<dyn AsyncStream>, Option<Arc<SshConnection>>, Option<std::net::SocketAddr>) = match route {
        RdpRoute::Direct => {
            let stream = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await
                .map_err(|_| ProtoError::Transport("RDP connection timed out.".into()))?
                .map_err(|error| ProtoError::Transport(format!("Could not connect to RDP destination: {error}")))?;
            let peer_addr = stream.peer_addr().ok();
            (Box::new(stream), None, peer_addr)
        }
        RdpRoute::Ssh(ssh) => {
            let stream = tokio::time::timeout(timeout, ssh.open_direct_tcpip_stream(host, port)).await
                .map_err(|_| ProtoError::Transport("RDP SSH channel timed out.".into()))??;
            (Box::new(stream), Some(ssh), None)
        }
    };
    Ok(RdpStream { stream, server_name: host.to_string(), peer_addr, _ssh: ssh })
}

impl AsyncRead for RdpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for RdpStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

/// Post-negotiation stream handed to the session stage: TLS-upgraded for the
/// enhanced security modes (NLA, TLS), plain for explicitly selected
/// standard RDP security, which has no TLS upgrade step.
pub enum RdpSessionStream {
    Tls(Box<tokio_rustls::client::TlsStream<RdpStream>>),
    Plain(RdpStream),
}

impl AsyncRead for RdpSessionStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RdpSessionStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_stream_preserves_identity_and_transports_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 4];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            socket.write_all(b"pong").await.unwrap();
        });
        let mut stream = connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        assert_eq!(stream.server_name(), "127.0.0.1");
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn tls_upgrade_uses_the_stream_destination_identity() {
        let pki = sshboss_test_support::generate_test_tls_pki(32);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki.server_config));
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            acceptor.accept(socket).await.is_ok()
        });
        let stream = connect("localhost", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (_tls, key, _leaf) = crate::rdp_tls::upgrade_rdp(stream, Some(&pki.ca_cert_pem)).await.unwrap();
        assert!(!key.is_empty());
        assert!(peer.await.unwrap());
    }

    #[tokio::test]
    async fn invalid_destinations_fail_before_connecting() {
        for (host, port) in [("", 3389), ("*.example.com", 3389), ("https://example.com", 3389), ("example.com", 0)] {
            assert!(connect(host, port, RdpRoute::Direct, Duration::from_secs(1)).await.is_err());
        }
    }
}

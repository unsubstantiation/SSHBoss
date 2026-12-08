//! Pure-Rust loopback proxy fixture (`ProxyTestServer`) replacing
//! `source/linux/tests/TestProxyServer.py`.
//!
//! Speaks SOCKS5 (RFC 1928 + RFC 1929 username/password), SOCKS4 / SOCKS4a
//! (`0.0.0.1` + NUL-terminated domain after userid, 8-byte CD 0x5A/0x5B reply),
//! and HTTP `CONNECT` with Basic `Proxy-Authorization`, recording every
//! `AUTH`, `CONNECT`, and `REJECT` event in order for assertions.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFixtureKind {
    Socks5,
    Socks4,
    Http,
}

pub type ProxyKind = ProxyFixtureKind;

impl ProxyFixtureKind {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Self::Http,
            "socks4" => Self::Socks4,
            _ => Self::Socks5,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyServerConfig {
    pub kind: ProxyFixtureKind,
    pub credentials: String,
    pub port: u16,
    pub echo_stdout: bool,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            kind: ProxyFixtureKind::Socks5,
            credentials: String::new(),
            port: 0,
            echo_stdout: false,
        }
    }
}

impl ProxyServerConfig {
    pub fn from_env() -> Self {
        Self {
            kind: ProxyFixtureKind::parse(
                &std::env::var("SSHBOSS_TEST_PROXY_KIND").unwrap_or_default(),
            ),
            credentials: std::env::var("SSHBOSS_TEST_PROXY_AUTH").unwrap_or_default(),
            port: std::env::var("SSHBOSS_TEST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            echo_stdout: false,
        }
    }
}

struct ProxyShared {
    kind: ProxyFixtureKind,
    credentials: String,
    echo_stdout: bool,
    reports: Mutex<Vec<String>>,
    cursor: AtomicUsize,
    notify: Notify,
}

impl ProxyShared {
    fn report(&self, line: impl Into<String>) {
        let line = line.into();
        if self.echo_stdout {
            println!("{line}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        self.reports.lock().unwrap().push(line);
        self.notify.notify_waiters();
    }
}

pub struct ProxyTestServer {
    port: u16,
    shared: Arc<ProxyShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl ProxyTestServer {
    pub async fn start(cfg: ProxyServerConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build ProxyTestServer runtime");
        let bind_port = cfg.port;
        let shared = Arc::new(ProxyShared {
            kind: cfg.kind,
            credentials: cfg.credentials,
            echo_stdout: cfg.echo_stdout,
            reports: Mutex::new(Vec::new()),
            cursor: AtomicUsize::new(0),
            notify: Notify::new(),
        });
        let loop_shared = Arc::clone(&shared);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        rt.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", bind_port))
                .await
                .expect("bind ProxyTestServer");
            let port = listener.local_addr().expect("proxy local_addr").port();
            let _ = ready_tx.send(port);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((client, _)) = accepted else { break; };
                        let _ = client.set_nodelay(true);
                        let conn_shared = Arc::clone(&loop_shared);
                        tokio::spawn(async move {
                            let _ = handle_client(client, conn_shared).await;
                        });
                    }
                }
            }
        });
        let port = ready_rx.await.expect("ProxyTestServer ready");
        Self {
            port,
            shared,
            shutdown_tx: Some(shutdown_tx),
            rt: Some(rt),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits up to `timeout` for a report line starting with or containing
    /// `needle` at or after the unread cursor, returning all lines from the
    /// cursor through the matching line inclusive and advancing the cursor.
    pub async fn wait_for_report(&self, needle: &str, timeout: Duration) -> Vec<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.shared.notify.notified();
            {
                let guard = self.shared.reports.lock().unwrap();
                let start = self.shared.cursor.load(Ordering::SeqCst);
                if let Some(rel_idx) = guard[start..]
                    .iter()
                    .position(|line| line.starts_with(needle) || line.contains(needle))
                {
                    let end = start + rel_idx + 1;
                    let out = guard[start..end].to_vec();
                    self.shared.cursor.store(end, Ordering::SeqCst);
                    return out;
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "ProxyTestServer timed out waiting for '{needle}'; seen since {start}: {:?}",
                        &guard[start..]
                    );
                }
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }

    /// Returns any report lines recorded since the unread cursor without
    /// blocking, advancing the cursor.
    pub fn drain_reports(&self) -> Vec<String> {
        let guard = self.shared.reports.lock().unwrap();
        let start = self.shared.cursor.load(Ordering::SeqCst);
        let out = guard[start..].to_vec();
        self.shared.cursor.store(guard.len(), Ordering::SeqCst);
        out
    }
}

impl Drop for ProxyTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

async fn handle_client(mut client: TcpStream, shared: Arc<ProxyShared>) -> io::Result<()> {
    match shared.kind {
        ProxyFixtureKind::Http => handle_http(&mut client, &shared).await,
        ProxyFixtureKind::Socks4 => handle_socks4(&mut client, &shared).await,
        ProxyFixtureKind::Socks5 => handle_socks5(&mut client, &shared).await,
    }
}

async fn handle_socks5(client: &mut TcpStream, shared: &ProxyShared) -> io::Result<()> {
    let mut header = [0u8; 2];
    if client.read_exact(&mut header).await.is_err() || header[0] != 5 || header[1] == 0 {
        return Ok(());
    }
    let mut methods = vec![0u8; header[1] as usize];
    if client.read_exact(&mut methods).await.is_err() {
        return Ok(());
    }

    if !shared.credentials.is_empty() {
        if !methods.contains(&2) {
            let _ = client.write_all(b"\x05\xff").await;
            shared.report("REJECT no-authentication-method");
            return Ok(());
        }
        client.write_all(b"\x05\x02").await?;
        let mut auth_hdr = [0u8; 2];
        if client.read_exact(&mut auth_hdr).await.is_err() || auth_hdr[0] != 1 {
            return Ok(());
        }
        let mut user = vec![0u8; auth_hdr[1] as usize];
        client.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        client.read_exact(&mut pass).await?;
        let user_str = String::from_utf8_lossy(&user);
        let pass_str = String::from_utf8_lossy(&pass);
        let supplied = format!("{user_str}:{pass_str}");
        if supplied != shared.credentials {
            let _ = client.write_all(b"\x01\x01").await;
            shared.report("REJECT wrong-password");
            return Ok(());
        }
        client.write_all(b"\x01\x00").await?;
        shared.report(format!("AUTH {user_str}"));
    } else {
        if !methods.contains(&0) {
            let _ = client.write_all(b"\x05\xff").await;
            shared.report("REJECT no-authentication-method");
            return Ok(());
        }
        client.write_all(b"\x05\x00").await?;
    }

    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 5 {
        return Ok(());
    }
    if req[1] != 1 {
        let _ = client.write_all(b"\x05\x07\x00\x01\0\0\0\0\0\0").await;
        shared.report("REJECT unsupported-command");
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        3 => {
            let mut nlen = [0u8; 1];
            client.read_exact(&mut nlen).await?;
            let mut name = vec![0u8; nlen[0] as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => {
            let _ = client.write_all(b"\x05\x08\x00\x01\0\0\0\0\0\0").await;
            shared.report("REJECT unsupported-address");
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let Some(mut target) = connect_target(&host, port).await else {
        let _ = client.write_all(b"\x05\x05\x00\x01\0\0\0\0\0\0").await;
        shared.report(format!("REJECT host-unreachable {host}:{port}"));
        return Ok(());
    };
    client
        .write_all(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        .await?;
    shared.report(format!("CONNECT {host}:{port}"));
    let _ = tokio::io::copy_bidirectional(client, &mut target).await;
    Ok(())
}

async fn read_until_nul(client: &mut TcpStream, limit: usize) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    while data.len() < limit {
        let mut b = [0u8; 1];
        if client.read_exact(&mut b).await.is_err() {
            return None;
        }
        if b[0] == 0 {
            return Some(data);
        }
        data.push(b[0]);
    }
    None
}

async fn handle_socks4(client: &mut TcpStream, shared: &ProxyShared) -> io::Result<()> {
    let mut header = [0u8; 8];
    if client.read_exact(&mut header).await.is_err() || header[0] != 4 {
        return Ok(());
    }
    if header[1] != 1 {
        let _ = client.write_all(b"\x00\x5b\x00\x00\x00\x00\x00\x00").await;
        shared.report("REJECT unsupported-command");
        return Ok(());
    }
    let port = u16::from_be_bytes([header[2], header[3]]);
    let ip = [header[4], header[5], header[6], header[7]];
    let Some(userid) = read_until_nul(client, 256).await else {
        return Ok(());
    };
    let host = if ip == [0, 0, 0, 1] {
        // SOCKS4a: destination domain name follows userid's NUL.
        let Some(domain) = read_until_nul(client, 256).await else {
            return Ok(());
        };
        String::from_utf8_lossy(&domain).into_owned()
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    let supplied = String::from_utf8_lossy(&userid);
    if !shared.credentials.is_empty() {
        if supplied != shared.credentials {
            let _ = client.write_all(b"\x00\x5b\x00\x00\x00\x00\x00\x00").await;
            shared.report("REJECT wrong-userid");
            return Ok(());
        }
        shared.report(format!("AUTH {supplied}"));
    }
    let Some(mut target) = connect_target(&host, port).await else {
        let _ = client.write_all(b"\x00\x5b\x00\x00\x00\x00\x00\x00").await;
        shared.report(format!("REJECT host-unreachable {host}:{port}"));
        return Ok(());
    };
    client
        .write_all(b"\x00\x5a\x7f\x00\x00\x01\x00\x00")
        .await?;
    shared.report(format!("CONNECT {host}:{port}"));
    let _ = tokio::io::copy_bidirectional(client, &mut target).await;
    Ok(())
}

async fn handle_http(client: &mut TcpStream, shared: &ProxyShared) -> io::Result<()> {
    let mut data = Vec::new();
    let header_end = loop {
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if data.len() > 65536 {
            return Ok(());
        }
        let mut chunk = [0u8; 4096];
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        data.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&data[..header_end]).into_owned();
    let rest = &data[header_end + 4..];

    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let Some(target) = parts.next() else {
        return Ok(());
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if !shared.credentials.is_empty() {
        let expected = format!("Basic {}", BASE64.encode(shared.credentials.as_bytes()));
        if headers.get("proxy-authorization").map(String::as_str) != Some(expected.as_str()) {
            let _ = client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"sshboss-test\"\r\n\
                      Connection: close\r\n\
                      Content-Length: 4\r\n\r\n407\n",
                )
                .await;
            shared.report("REJECT wrong-password");
            return Ok(());
        }
        let user = shared.credentials.split(':').next().unwrap_or("");
        shared.report(format!("AUTH {user}"));
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        shared.report(format!("REJECT unsupported-method {method}"));
        return Ok(());
    }

    let (host, port_str) = match target.split_once(':') {
        Some((h, p)) => (h, p),
        None => (target, ""),
    };
    let port: u16 = if port_str.is_empty() {
        80
    } else {
        port_str.parse().unwrap_or(80)
    };

    let Some(mut target_sock) = connect_target(host, port).await else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
        shared.report(format!("REJECT host-unreachable {target}"));
        return Ok(());
    };
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    shared.report(format!("CONNECT {host}:{port_str}"));
    if !rest.is_empty() {
        target_sock.write_all(rest).await?;
    }
    let _ = tokio::io::copy_bidirectional(client, &mut target_sock).await;
    Ok(())
}

async fn connect_target(host: &str, port: u16) -> Option<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    Some(stream)
}

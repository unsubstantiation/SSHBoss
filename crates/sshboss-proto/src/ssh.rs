//! Pure-Rust SSH-2 client transport built on `russh` (`ring` crypto provider):
//! - Fail-closed SHA-256 and MD5 host-key verification (`destination` & `tunnel`)
//! - Password, public-key (OpenSSH PEM, PKCS#8, and PuTTY `.ppk` v2/v3 via
//!   `sshboss-crypto`), SSH Agent (`AgentClient` over platform/duplex streams),
//!   keyboard-interactive authentication
//! - Exec channels, SFTP subsystem channels, and `direct-tcpip` jump channels

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD};
use base64::Engine as _;
use sshboss_platform::AsyncStream;
use md5::Md5;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_encoding::Encode;
use russh::keys::{decode_secret_key, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
pub use russh::ChannelMsg;
use russh::{Channel, ChannelStream, Disconnect};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::proxy::{connect_stream_maybe_proxied, connect_tcp_maybe_proxied, ProxyConfig, ProxyKind};
use crate::{evaluate_host_key_extended, ProtoError};

const DEFAULT_SSH_TIMEOUT_SECS: u64 = 20;

#[derive(Debug)]
enum PtyShellCommand {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

/// Output/lifecycle events emitted by an interactive SSH PTY shell channel.
#[derive(Debug, Clone)]
pub enum PtyShellEvent {
    Data(Vec<u8>),
    ExitStatus(u32),
    /// The server refused the pseudo-terminal or the shell it was asked for.
    ///
    /// russh's `request_pty` and `request_shell` only *set* `want_reply`; they
    /// send the request and return without waiting for the answer, which is
    /// what `Channel::send_msg` does with the flag. A server that answers
    /// SSH_MSG_CHANNEL_FAILURE therefore leaves the channel open and entirely
    /// silent - and silence is indistinguishable from a shell that has not
    /// printed its prompt yet. Reading the refusal is the only thing that
    /// separates "no shell will ever run here" from "wait a moment".
    Failed(String),
    Closed,
}

/// Cloneable sender handle controlling an interactive SSH PTY shell channel.
#[derive(Clone, Debug)]
pub struct PtyShellHandle {
    tx: tokio::sync::mpsc::UnboundedSender<PtyShellCommand>,
}

impl PtyShellHandle {
    pub fn write_bytes(&self, bytes: Vec<u8>) -> Result<(), ProtoError> {
        self.tx
            .send(PtyShellCommand::Write(bytes))
            .map_err(|_| ProtoError::Transport("SSH terminal channel is closed.".to_string()))
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<(), ProtoError> {
        self.tx
            .send(PtyShellCommand::Resize { cols, rows })
            .map_err(|_| ProtoError::Transport("SSH terminal channel is closed.".to_string()))
    }

    pub fn close(&self) {
        let _ = self.tx.send(PtyShellCommand::Close);
    }
}

/// Produces an async stream connected to an SSH agent (e.g. OS `SSH_AUTH_SOCK`
/// / Windows named pipe via `SystemSshAgentConnector`, or an in-memory duplex
/// stream in integration tests).
#[async_trait]
pub trait SshAgentConnector: Send + Sync {
    async fn connect(&self) -> Result<Option<Box<dyn AsyncStream>>, ProtoError>;

    /// User-facing reason the connector reports when it has no agent to ask
    /// at all, or `None` when absence is unremarkable (no socket was found).
    fn missing_reason(&self) -> Option<String> {
        None
    }
}

/// Default OS SSH agent connector delegating to `sshboss_platform::connect_system_ssh_agent`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSshAgentConnector;

#[async_trait]
impl SshAgentConnector for SystemSshAgentConnector {
    async fn connect(&self) -> Result<Option<Box<dyn AsyncStream>>, ProtoError> {
        sshboss_platform::connect_system_ssh_agent()
            .await
            .map_err(|e| ProtoError::Transport(format!("SSH agent connection failed: {e}")))
    }

    fn missing_reason(&self) -> Option<String> {
        sshboss_platform::ssh_agent_missing_reason().map(str::to_string)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedServerHostKey {
    pub role: String,
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub sha256_fingerprint: String,
    pub md5_fingerprint: String,
    pub pubkey_base64: String,
}

pub type HostKeyDecisionCallback =
    Arc<dyn Fn(&ObservedServerHostKey) -> Result<(), ProtoError> + Send + Sync>;
pub type SshEventLogger = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct SshConnectConfig {
    pub tab_id: u64,
    /// `"destination"` or `"tunnel"`.
    pub role: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    /// Raw PEM / OpenSSH / `.ppk` key text (takes precedence over `private_key_path`).
    pub private_key_pem: Option<Zeroizing<String>>,
    /// Filesystem path to an OpenSSH / PEM / `.ppk` private key file.
    pub private_key_path: Option<String>,
    pub key_passphrase: Option<Zeroizing<String>>,
    /// Explicit `-hostkey` pin (`SHA256:...`, `MD5:...`, or `<alg> [bits] <fp>`).
    pub pinned_host_key: Option<String>,
    /// Existing cached fingerprint for `(host, port, key_type)`.
    pub known_host_key: Option<String>,
    /// Explicit CLI `-hostkey=*` override (never cached, keeps `evaluate_host_key_extended` fail-closed).
    pub danger_accept_any_host_key: bool,
    /// Optional custom host-key verifier invoked during `check_server_key` before userauth.
    pub host_key_decision: Option<HostKeyDecisionCallback>,
    pub try_agent: bool,
    pub agent_connector: Option<Arc<dyn SshAgentConnector>>,
    pub event_logger: Option<SshEventLogger>,
    pub proxy: Option<ProxyConfig>,
    /// Ordered authenticated jumps preceding this SSH endpoint.
    pub prior_hops: Vec<SshConnectConfig>,
    pub connect_timeout: Duration,
}

impl SshConnectConfig {
    /// The settings for a later connection to a server that has already been
    /// accepted: only the key it presented is trusted, without asking again.
    pub(crate) fn pinned_to(&self, fingerprint: &str) -> Self {
        Self {
            host_key_decision: None,
            event_logger: None,
            danger_accept_any_host_key: false,
            pinned_host_key: Some(fingerprint.to_string()),
            ..self.clone()
        }
    }
}

impl Default for SshConnectConfig {
    fn default() -> Self {
        Self {
            tab_id: 0,
            role: "destination".to_string(),
            host: String::new(),
            port: 22,
            username: String::new(),
            password: None,
            private_key_pem: None,
            private_key_path: None,
            key_passphrase: None,
            pinned_host_key: None,
            known_host_key: None,
            danger_accept_any_host_key: false,
            host_key_decision: None,
            try_agent: false,
            agent_connector: None,
            event_logger: None,
            proxy: None,
            prior_hops: Vec::new(),
            connect_timeout: Duration::from_secs(DEFAULT_SSH_TIMEOUT_SECS),
        }
    }
}

/// Computes `(key_type, sha256_fingerprint, md5_fingerprint, pubkey_base64)` from
/// the RFC 4253 SSH wire encoding of `public_key`.
pub fn compute_ssh_key_details(
    public_key: &PublicKey,
) -> Result<(String, String, String, String), ProtoError> {
    let mut wire_blob = Vec::new();
    public_key
        .key_data()
        .encode(&mut wire_blob)
        .map_err(|e| ProtoError::Transport(format!("Failed to encode SSH server key: {e}")))?;

    let sha256_b64 = BASE64_NO_PAD.encode(Sha256::digest(&wire_blob));
    let sha256_fp = format!("SHA256:{sha256_b64}");

    let md5_bytes = Md5::digest(&wire_blob);
    let md5_hex = md5_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let md5_fp = format!("MD5:{md5_hex}");
    let pubkey_b64 = BASE64_STD.encode(&wire_blob);

    Ok((
        public_key.algorithm().as_str().to_string(),
        sha256_fp,
        md5_fp,
        pubkey_b64,
    ))
}

/// Computes `(key_type, sha256_fingerprint, md5_fingerprint)` directly from the
/// RFC 4253 SSH wire encoding of `public_key`.
pub fn compute_ssh_fingerprints(
    public_key: &PublicKey,
) -> Result<(String, String, String), ProtoError> {
    let (alg, sha256_fp, md5_fp, _) = compute_ssh_key_details(public_key)?;
    Ok((alg, sha256_fp, md5_fp))
}

/// Decodes an SSH private key from OpenSSH PEM, PKCS#8 PEM, or PuTTY
/// `.ppk` v2/v3 text.
pub fn load_private_key_text(
    raw_key_text: &str,
    passphrase: Option<&str>,
) -> Result<PrivateKey, ProtoError> {
    let trimmed = raw_key_text.trim_start_matches('\u{feff}');
    if trimmed.trim_start().starts_with("PuTTY-User-Key-File-") {
        let openssh_pem =
            sshboss_crypto::ppk::ppk_to_openssh_pem(trimmed, passphrase.unwrap_or(""), None)
                .map_err(|e| ProtoError::Transport(format!("Failed to load PPK private key: {e}")))?;
        return decode_secret_key(openssh_pem.as_str(), None)
            .map_err(|e| ProtoError::Transport(format!("Failed to decode converted PPK key: {e}")));
    }

    if trimmed.contains("Proc-Type:") && trimmed.contains("DEK-Info:") {
        return Err(ProtoError::Transport(
            "SSH private key uses legacy RFC 1421 PEM encryption, which is not supported; re-export it in OpenSSH or PKCS#8 format (for example with `ssh-keygen -p -m pkcs8 -f <key>`).".to_string(),
        ));
    }

    decode_secret_key(trimmed, passphrase)
        .map_err(|e| ProtoError::Transport(format!("Failed to decode SSH private key: {e}")))
}

/// Extracts an OpenSSH `authorized_keys` public-key line from an OpenSSH `.pub`
/// file, OpenSSH PEM, PKCS#8 PEM, or PuTTY `.ppk` v2/v3 key.
pub fn extract_openssh_public_key_line(
    raw_key_text: &str,
    passphrase: Option<&str>,
) -> Result<String, ProtoError> {
    let trimmed = raw_key_text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with("-----BEGIN ") && !trimmed.starts_with("PuTTY-User-Key-File-") {
        for line in trimmed.lines() {
            let candidate = line.trim();
            if candidate.is_empty() || candidate.starts_with('#') {
                continue;
            }
            if let Ok(pk) = PublicKey::from_openssh(candidate) {
                return pk.to_openssh().map_err(|e| {
                    ProtoError::Transport(format!("Failed to format OpenSSH public key: {e}"))
                });
            }
            break;
        }
    }
    let priv_key = load_private_key_text(raw_key_text, passphrase)?;
    priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| ProtoError::Transport(format!("Failed to format OpenSSH public key: {e}")))
}

type ObservedSshFingerprint = Arc<Mutex<Option<(String, String)>>>;

/// Reverse-forward (`tcpip-forward`) listeners keyed by the server-side
/// bound port. A forwarded channel for a port with no registered sender is
/// refused by the handler, so the server can never push unsolicited streams
/// at a connection that did not ask for them (X2Go sound/folder sharing).
type ForwardedListeners =
    Arc<Mutex<HashMap<u32, tokio::sync::mpsc::UnboundedSender<ChannelStream<client::Msg>>>>>;

struct SshClientHandler {
    tab_id: u64,
    role: String,
    host: String,
    port: u16,
    pinned_host_key: Option<String>,
    known_host_key: Option<String>,
    danger_accept_any_host_key: bool,
    host_key_decision: Option<HostKeyDecisionCallback>,
    rejection: Arc<Mutex<Option<ProtoError>>>,
    observed_fingerprint: ObservedSshFingerprint,
    event_logger: Option<SshEventLogger>,
    forwarded_listeners: ForwardedListeners,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Some(log) = &self.event_logger {
            log(&format!("SSH negotiated key exchange: {}.", names.kex.as_ref()));
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // Deliver only to a listener this connection registered for the exact
        // port; anything else is refused so unsolicited forwarded channels
        // cannot reach the application.
        let sender = self
            .forwarded_listeners
            .lock()
            .ok()
            .and_then(|listeners| listeners.get(&connected_port).cloned());
        match sender {
            Some(sender) => {
                reply.accept().await;
                let stream = channel.into_stream();
                if sender.send(stream).is_err() {
                    // The listener task is gone; dropping the stream closes
                    // the channel on the peer.
                }
                Ok(())
            }
            None => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                Ok(())
            }
        }
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let (key_type, sha256_fp, md5_fp, pubkey_b64) = match compute_ssh_key_details(&pubkey) {
            Ok(v) => v,
            Err(err) => {
                if let Ok(mut guard) = self.rejection.lock() {
                    *guard = Some(err);
                }
                return Ok(false);
            }
        };

        if let Ok(mut obs) = self.observed_fingerprint.lock() {
            *obs = Some((key_type.clone(), sha256_fp.clone()));
        }

        if let Some(ref cb) = self.host_key_decision {
            let info = ObservedServerHostKey {
                role: self.role.clone(),
                host: self.host.clone(),
                port: self.port,
                key_type,
                sha256_fingerprint: sha256_fp,
                md5_fingerprint: md5_fp,
                pubkey_base64: pubkey_b64,
            };
            match cb(&info) {
                Ok(()) => return Ok(true),
                Err(err) => {
                    if let Ok(mut guard) = self.rejection.lock() {
                        *guard = Some(err);
                    }
                    return Ok(false);
                }
            }
        }

        if self.danger_accept_any_host_key {
            return Ok(true);
        }

        match evaluate_host_key_extended(
            self.tab_id,
            &self.role,
            &self.host,
            self.port,
            self.pinned_host_key.as_deref(),
            self.known_host_key.as_deref(),
            &key_type,
            &sha256_fp,
            &md5_fp,
        ) {
            Ok(()) => {
                if let Some(log) = &self.event_logger {
                    if crate::host_key_accepted_by_md5(
                        self.pinned_host_key.as_deref(),
                        self.known_host_key.as_deref(),
                        &key_type,
                        &sha256_fp,
                        &md5_fp,
                    ) {
                        log(crate::MD5_PIN_WARNING);
                    }
                }
                Ok(true)
            }
            Err(Ok(challenge)) => {
                if let Ok(mut guard) = self.rejection.lock() {
                    *guard = Some(ProtoError::HostKeyChallengeRequired {
                        role: challenge.role,
                        state: challenge.state,
                        host: challenge.host,
                        port: challenge.port,
                        fingerprint: challenge.fingerprint,
                    });
                }
                Ok(false)
            }
            Err(Err(policy_err)) => {
                if let Ok(mut guard) = self.rejection.lock() {
                    *guard = Some(policy_err);
                }
                Ok(false)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Authenticated pure-Rust SSH-2 session handle.
pub struct SshConnection {
    handle: tokio::sync::Mutex<Handle<SshClientHandler>>,
    observed_key_type: String,
    observed_fingerprint: String,
    timeout: Duration,
    direct_peer_ip: Option<std::net::IpAddr>,
    jump_parents: Vec<SshConnection>,
    forwarded_listeners: ForwardedListeners,
}

impl SshConnection {
    /// Connects over TCP (or configured client proxy) and authenticates.
    pub async fn connect(cfg: &SshConnectConfig) -> Result<Self, ProtoError> {
        if !cfg.prior_hops.is_empty() {
            return Err(ProtoError::Transport("SSH jump chain must be opened through the tunnel connector.".to_string()));
        }
        if let Some(log) = &cfg.event_logger { log("Opening SSH transport (including any configured proxy)."); }
        if cfg.proxy.as_ref().is_none_or(|p| p.kind == ProxyKind::None) {
            let tcp = connect_tcp_maybe_proxied(&cfg.host, cfg.port, None, cfg.connect_timeout).await?;
            let _ = tcp.set_nodelay(true);
            let direct_peer_ip = tcp.peer_addr().ok().map(|addr| addr.ip());
            if let Some(log) = &cfg.event_logger { log("SSH transport established; starting handshake and host-key verification."); }
            let mut conn = Self::connect_over_stream(cfg, tcp).await?;
            conn.direct_peer_ip = direct_peer_ip;
            Ok(conn)
        } else {
            let stream = connect_stream_maybe_proxied(
                &cfg.host,
                cfg.port,
                cfg.proxy.as_ref(),
                cfg.connect_timeout,
            )
            .await?;
            if let Some(log) = &cfg.event_logger { log("SSH transport established; starting handshake and host-key verification."); }
            Self::connect_over_stream(cfg, stream).await
        }
    }

    /// Returns the direct TCP peer IP address when the SSH connection was opened
    /// without a proxy or jump-host stream.
    pub fn direct_peer_ip(&self) -> Option<std::net::IpAddr> {
        self.direct_peer_ip
    }

    /// Runs the SSH handshake, fail-closed host-key verification, and user
    /// authentication over any pre-established async byte stream (e.g. a
    /// jump-host `direct-tcpip` channel stream!).
    pub async fn connect_over_stream<S>(
        cfg: &SshConnectConfig,
        stream: S,
    ) -> Result<Self, ProtoError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !cfg.prior_hops.is_empty() {
            return Err(ProtoError::Transport("SSH jump chain must be opened through the tunnel connector.".to_string()));
        }
        if cfg.username.trim().is_empty() {
            return Err(ProtoError::Transport(
                "SSH username must not be empty.".to_string(),
            ));
        }
        // Fail closed immediately on weak host-key pins unless custom callback / explicit override
        if !cfg.danger_accept_any_host_key && cfg.host_key_decision.is_none() {
            if let Some(pin) = cfg.pinned_host_key.as_deref().map(str::trim) {
                let lower = pin.to_ascii_lowercase();
                if lower == "*" || lower == "acceptnew" || lower == "any" || lower == "none" {
                    return Err(ProtoError::WeakHostKeyPolicy(pin.to_string()));
                }
            }
        }

        let russh_cfg = Arc::new(build_russh_client_config());
        let handshake_timeout = if cfg.host_key_decision.is_some() {
            cfg.connect_timeout.max(Duration::from_secs(120))
        } else {
            cfg.connect_timeout.max(Duration::from_secs(5))
        };

        let rejection: Arc<Mutex<Option<ProtoError>>> = Arc::new(Mutex::new(None));
        let observed: ObservedSshFingerprint = Arc::new(Mutex::new(None));
        let forwarded_listeners: ForwardedListeners = Arc::new(Mutex::new(HashMap::new()));

        let handler = SshClientHandler {
            tab_id: cfg.tab_id,
            role: cfg.role.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            pinned_host_key: cfg.pinned_host_key.clone(),
            known_host_key: cfg.known_host_key.clone(),
            danger_accept_any_host_key: cfg.danger_accept_any_host_key,
            host_key_decision: cfg.host_key_decision.clone(),
            rejection: Arc::clone(&rejection),
            observed_fingerprint: Arc::clone(&observed),
            event_logger: cfg.event_logger.clone(),
            forwarded_listeners: Arc::clone(&forwarded_listeners),
        };

        let mut handle = match tokio::time::timeout(
            handshake_timeout,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        {
            Ok(Ok(h)) => h,
            Ok(Err(err)) => {
                if let Ok(mut guard) = rejection.lock() {
                    if let Some(proto_err) = guard.take() {
                        return Err(proto_err);
                    }
                }
                return Err(ProtoError::Transport(format!(
                    "SSH handshake with {}:{} failed: {err}",
                    cfg.host, cfg.port
                )));
            }
            Err(_) => {
                return Err(ProtoError::Transport(format!(
                    "SSH handshake with {}:{} timed out after {}s",
                    cfg.host,
                    cfg.port,
                    handshake_timeout.as_secs()
                )));
            }
        };

        if let Some(log) = &cfg.event_logger { log("SSH handshake and host-key verification completed; starting authentication."); }
        tokio::time::timeout(handshake_timeout, Self::authenticate(&mut handle, cfg))
            .await
            .map_err(|_| {
                ProtoError::Transport(format!(
                    "SSH authentication with {}:{} timed out after {}s",
                    cfg.host,
                    cfg.port,
                    handshake_timeout.as_secs()
                ))
            })??;
        if let Some(log) = &cfg.event_logger { log("SSH authentication completed."); }

        let (observed_key_type, observed_fingerprint) = observed
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or_default();

        Ok(Self {
            handle: tokio::sync::Mutex::new(handle),
            observed_key_type,
            observed_fingerprint,
            timeout: cfg.connect_timeout.max(Duration::from_secs(1)),
            direct_peer_ip: None,
            jump_parents: Vec::new(),
            forwarded_listeners,
        })
    }

    async fn authenticate(
        handle: &mut Handle<SshClientHandler>,
        cfg: &SshConnectConfig,
    ) -> Result<(), ProtoError> {
        let mut last_error: Option<String> = None;

        // 0. Probe `none` userauth (and allow `none` auth).
        if let Some(log) = &cfg.event_logger { log("Checking server authentication methods."); }
        match handle.authenticate_none(&cfg.username).await {
            Ok(AuthResult::Success) => {
                if let Some(log) = &cfg.event_logger { log("Server accepted authentication without credentials."); }
                return Ok(());
            },
            Ok(AuthResult::Failure { .. }) => {}
            Err(_) => {}
        }

        // 1. Explicit private key (PEM / OpenSSH / PPK)
        let key_material = if let Some(pem) = cfg.private_key_pem.as_deref() {
            Some(pem.as_str().to_string())
        } else if let Some(path) = cfg.private_key_path.as_deref().filter(|p| !p.is_empty()) {
            let text = tokio::fs::read_to_string(path).await.map_err(|e| {
                ProtoError::Transport(format!("Failed to read SSH private key '{path}': {e}"))
            })?;
            Some(text)
        } else {
            None
        };

        if let Some(raw_key) = key_material {
            if let Some(log) = &cfg.event_logger { log("Trying configured SSH private key."); }
            let key_pair = load_private_key_text(
                &raw_key,
                cfg.key_passphrase.as_deref().map(String::as_str),
            )?;
            let rsa_hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| ProtoError::Transport(format!("RSA hash negotiation failed: {e}")))?
                .flatten();
            let auth_res = handle
                .authenticate_publickey(
                    &cfg.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
                )
                .await
                .map_err(|e| ProtoError::Transport(format!("Public-key auth error: {e}")))?;
            if auth_res.success() {
                if let Some(log) = &cfg.event_logger { log("Server accepted SSH private-key authentication."); }
                return Ok(());
            }
            if let Some(log) = &cfg.event_logger { log("Server rejected the SSH private key."); }
            last_error = Some("Server rejected private key authentication.".to_string());
        }

        // 2. SSH Agent (`AgentClient` over platform or custom stream)
        if cfg.try_agent || cfg.agent_connector.is_some() {
            if let Some(log) = &cfg.event_logger { log("Checking SSH agent identities."); }
            let connector: Arc<dyn SshAgentConnector> = cfg
                .agent_connector
                .clone()
                .unwrap_or_else(|| Arc::new(SystemSshAgentConnector));
            if let Some(agent_stream) = connector.connect().await? {
                let mut agent = AgentClient::connect(agent_stream);
                // This is a fresh, local agent connection for this SSH session,
                // including when the SSH transport runs through a jump host.
                // It is not an agent-forwarding channel.
                let binding_result = match handle.agent_session_binding() {
                    Some(binding) => agent.bind_session(binding, false).await
                        .map_err(|error| format!("SSH agent session binding failed: {error}")),
                    None => Err("SSH agent session binding is unavailable for this SSH session.".to_string()),
                };
                let can_request_identities = match binding_result {
                    Ok(()) => {
                        if let Some(log) = &cfg.event_logger { log("SSH agent session binding succeeded."); }
                        true
                    },
                    Err(error) => {
                        if let Some(log) = &cfg.event_logger { log(&error); }
                        last_error = Some(error);
                        false
                    }
                };
                if can_request_identities {
                    match agent.request_identities().await {
                        Ok(identities) => {
                            let rsa_hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
                            let mut agent_error = None;
                            for identity in identities {
                                let result = match identity {
                                    AgentIdentity::PublicKey { key, .. } => handle
                                        .authenticate_publickey_with(&cfg.username, key, rsa_hash, &mut agent).await,
                                    AgentIdentity::Certificate { certificate, .. } => handle
                                        .authenticate_certificate_with(&cfg.username, certificate, rsa_hash, &mut agent).await,
                                };
                                match result {
                                    Ok(result) if result.success() => {
                                        if let Some(log) = &cfg.event_logger { log("Server accepted an SSH agent identity."); }
                                        return Ok(());
                                    }
                                    Ok(_) => {}
                                    Err(error) => {
                                        let message = format!("SSH agent authentication failed: {error}");
                                        if let Some(log) = &cfg.event_logger { log(&message); }
                                        agent_error = Some(message);
                                    }
                                }
                            }
                            last_error = Some(agent_error.unwrap_or_else(|| "SSH agent keys were rejected by server.".to_string()));
                        }
                        Err(error) => {
                            last_error = Some(format!("Failed to request SSH agent identities: {error}"));
                        }
                    }
                }
            } else if let Some(reason) = connector.missing_reason() {
                last_error = Some(reason);
            }
        }

        // 3. Password authentication
        if let Some(password) = cfg.password.as_deref() {
            if let Some(log) = &cfg.event_logger { log("Trying password authentication."); }
            let auth_res = handle
                .authenticate_password(&cfg.username, password.as_str())
                .await
                .map_err(|e| ProtoError::Transport(format!("Password auth error: {e}")))?;
            if auth_res.success() {
                if let Some(log) = &cfg.event_logger { log("Server accepted password authentication."); }
                return Ok(());
            }
            if let Some(log) = &cfg.event_logger { log("Server rejected password authentication."); }
            last_error = Some("Server rejected password authentication.".to_string());
        }

        // 4. Keyboard-interactive authentication, answering with the password
        if let Some(password) = &cfg.password {
            if let Some(log) = &cfg.event_logger { log("Trying keyboard-interactive authentication."); }
            if let Ok(mut step) = handle
                .authenticate_keyboard_interactive_start(&cfg.username, None::<String>)
                .await
            {
                for _round in 0..8 {
                    match step {
                        KeyboardInteractiveAuthResponse::Success => {
                            if let Some(log) = &cfg.event_logger { log("Server accepted keyboard-interactive authentication."); }
                            return Ok(());
                        },
                        KeyboardInteractiveAuthResponse::Failure { .. } => {
                            last_error = Some(
                                "Server rejected keyboard-interactive authentication.".to_string(),
                            );
                            break;
                        }
                        KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                            let answers = vec![password.as_str().to_string(); prompts.len()];
                            step = handle
                                .authenticate_keyboard_interactive_respond(answers)
                                .await
                                .map_err(|e| {
                                    ProtoError::Transport(format!(
                                        "Keyboard-interactive response error: {e}"
                                    ))
                                })?;
                        }
                    }
                }
            }
        }

        Err(ProtoError::Transport(last_error.unwrap_or_else(|| {
            format!(
                "Authentication failed for {}@{}:{}.",
                cfg.username, cfg.host, cfg.port
            )
        })))
    }

    pub fn observed_key_type(&self) -> &str {
        &self.observed_key_type
    }

    pub fn observed_fingerprint(&self) -> &str {
        &self.observed_fingerprint
    }

    /// The observed host-key fingerprint as the `RemoteSession::observed_host_key`
    /// answer, shared by the SSH-based protocol clients.
    pub(crate) fn observed_host_key(&self) -> Option<&str> {
        Some(self.observed_fingerprint())
    }

    /// Opens a fresh SSH session channel.
    pub async fn open_session_channel(&self) -> Result<Channel<client::Msg>, ProtoError> {
        let guard = self.handle.lock().await;
        tokio::time::timeout(self.timeout, guard.channel_open_session())
            .await
            .map_err(|_| ProtoError::Transport("Timed out opening SSH session channel.".to_string()))?
            .map_err(|e| ProtoError::Transport(format!("Failed to open SSH session channel: {e}")))
    }

    /// Registers a receiver for reverse-forwarded (`tcpip-forward`) streams
    /// arriving on `port` (the server-side bound port). Register before
    /// requesting the forward when the port is known up front; a stream that
    /// arrives with no listener registered is refused by the handler.
    pub fn register_forwarded_listener(
        &self,
        port: u32,
    ) -> tokio::sync::mpsc::UnboundedReceiver<ChannelStream<client::Msg>> {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        if let Ok(mut listeners) = self.forwarded_listeners.lock() {
            listeners.insert(port, sender);
        }
        receiver
    }

    /// Drops the reverse-forward listener for `port`, if any. Streams that
    /// arrive afterwards are refused again.
    pub fn unregister_forwarded_listener(&self, port: u32) {
        if let Ok(mut listeners) = self.forwarded_listeners.lock() {
            listeners.remove(&port);
        }
    }

    /// Asks the server to listen on `bind_address`:`port` and forward
    /// connections back over this connection (`tcpip-forward`). Port 0 lets
    /// the server choose; the bound port is returned either way.
    pub async fn tcpip_forward(&self, bind_address: &str, port: u32) -> Result<u32, ProtoError> {
        let guard = self.handle.lock().await;
        tokio::time::timeout(self.timeout, guard.tcpip_forward(bind_address.to_string(), port))
            .await
            .map_err(|_| ProtoError::Transport("Timed out requesting SSH remote forward.".to_string()))?
            .map_err(|e| ProtoError::Transport(format!("SSH remote forward request failed: {e}")))
    }

    /// Cancels a previously requested remote forward (`cancel-tcpip-forward`).
    pub async fn cancel_tcpip_forward(&self, bind_address: &str, port: u32) -> Result<(), ProtoError> {
        let guard = self.handle.lock().await;
        tokio::time::timeout(self.timeout, guard.cancel_tcpip_forward(bind_address.to_string(), port))
            .await
            .map_err(|_| ProtoError::Transport("Timed out cancelling SSH remote forward.".to_string()))?
            .map_err(|e| ProtoError::Transport(format!("SSH remote forward cancel failed: {e}")))
    }

    /// Opens an SFTP subsystem channel and returns its bidirectional byte stream.
    pub async fn open_sftp_stream(&self) -> Result<ChannelStream<client::Msg>, ProtoError> {
        let mut channel = self.open_session_channel().await?;
        tokio::time::timeout(self.timeout, channel.request_subsystem(true, "sftp"))
            .await
            .map_err(|_| ProtoError::Transport("Timed out starting SFTP subsystem.".to_string()))?
            .map_err(|e| ProtoError::Transport(format!("Failed to start SFTP subsystem: {e}")))?;

        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            match tokio::time::timeout_at(deadline, channel.wait()).await {
                Ok(Some(ChannelMsg::Success)) => break,
                Ok(Some(ChannelMsg::WindowAdjusted { .. } | ChannelMsg::ExtendedData { .. })) => {}
                Ok(Some(ChannelMsg::Failure)) => {
                    return Err(ProtoError::Transport(
                        "The server refused to start the SFTP subsystem.".to_string(),
                    ));
                }
                Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => {
                    return Err(ProtoError::Transport(
                        "SSH channel closed while starting the SFTP subsystem.".to_string(),
                    ));
                }
                Ok(Some(other)) => {
                    return Err(ProtoError::Transport(format!(
                        "Unexpected SSH channel reply while starting SFTP subsystem: {other:?}"
                    )));
                }
                Err(_) => {
                    return Err(ProtoError::Transport(
                        "Timed out waiting for SFTP subsystem confirmation.".to_string(),
                    ));
                }
            }
        }
        Ok(channel.into_stream())
    }

    /// Opens a `direct-tcpip` forwarded stream to `dest_host:dest_port` through
    /// this SSH connection (used by `SshJumpTunnel` and the SOCKS5 jump relay).
    pub async fn open_direct_tcpip_stream(
        &self,
        dest_host: &str,
        dest_port: u16,
    ) -> Result<ChannelStream<client::Msg>, ProtoError> {
        let guard = self.handle.lock().await;
        let channel = tokio::time::timeout(
            self.timeout,
            guard.channel_open_direct_tcpip(dest_host, u32::from(dest_port), "127.0.0.1", 0),
        )
        .await
        .map_err(|_| {
            ProtoError::Transport(format!(
                "SSH tunnel forwarding to {dest_host}:{dest_port} failed: timed out."
            ))
        })?
        .map_err(|e| {
            ProtoError::Transport(format!(
                "SSH tunnel forwarding to {dest_host}:{dest_port} failed: {e}"
            ))
        })?;
        Ok(channel.into_stream())
    }

    /// Opens an exec channel running `command` and returns its bidirectional
    /// stream (stdin/stdout of the remote process). Unlike `exec_command`, this
    /// does not collect output — it is meant for persistent relay processes.
    pub async fn open_exec_stream(
        &self,
        command: &str,
    ) -> Result<ChannelStream<client::Msg>, ProtoError> {
        let mut channel = self.open_session_channel().await?;
        tokio::time::timeout(self.timeout, channel.exec(true, command))
            .await
            .map_err(|_| ProtoError::Transport(format!("Timed out starting '{command}'.")))?
            .map_err(|e| ProtoError::Transport(format!("SSH exec '{command}' failed: {e}")))?;
        Ok(channel.into_stream())
    }

    /// Executes a non-interactive remote command on an `exec` channel and
    /// collects stdout, stderr, and exit status.
    pub async fn exec_command(&self, command: &str) -> Result<ExecOutput, ProtoError> {
        let mut channel = self.open_session_channel().await?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| ProtoError::Transport(format!("SSH exec '{command}' failed: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExtendedData { .. } => {}
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status);
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok(ExecOutput {
            exit_code,
            stdout,
            stderr,
        })
    }

    /// Executes a fixed command with a total deadline and a combined output
    /// cap. On timeout/error the channel is closed best-effort; the SSH
    /// connection remains usable. A server is still responsible for stopping
    /// its child process when its exec channel closes.
    pub async fn exec_command_bounded(
        &self,
        command: &str,
        limit: Duration,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, ProtoError> {
        let deadline = tokio::time::Instant::now() + limit;
        let mut channel = tokio::time::timeout_at(deadline, self.open_session_channel())
            .await
            .map_err(|_| ProtoError::Transport("Timed out opening the monitoring channel.".into()))??;
        let result = async {
            tokio::time::timeout_at(deadline, channel.exec(true, command))
                .await
                .map_err(|_| ProtoError::Transport("Timed out starting the monitoring probe.".into()))?
                .map_err(|error| ProtoError::Transport(format!("SSH monitoring exec failed: {error}")))?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code = None;
            let mut eof = false;
            loop {
                let message = tokio::time::timeout_at(deadline, channel.wait())
                    .await
                    .map_err(|_| ProtoError::Transport("Timed out reading the monitoring probe.".into()))?;
                match message {
                    Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.extend_from_slice(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                        if eof { break; }
                    }
                    Some(ChannelMsg::Eof) => {
                        eof = true;
                        if exit_code.is_some() { break; }
                    }
                    Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
                if stdout.len().saturating_add(stderr.len()) > max_output_bytes {
                    return Err(ProtoError::Transport(format!(
                        "Monitoring output exceeded the {max_output_bytes}-byte limit."
                    )));
                }
            }
            Ok(ExecOutput { exit_code, stdout, stderr })
        }.await;
        if result.is_err() {
            let _ = tokio::time::timeout(Duration::from_millis(250), channel.close()).await;
        }
        result
    }

    /// Runs a command feeding `stdin` to it, with a total deadline and a
    /// combined output cap. Used to upload small files (for example the
    /// per-session X2Go folder-sharing key) without a separate SFTP round
    /// trip; the caller composes the command so the receiving side controls
    /// file permissions (`umask`, `mkdir -p`, ...).
    pub async fn exec_command_with_stdin(
        &self,
        command: &str,
        stdin: &[u8],
        limit: Duration,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, ProtoError> {
        let deadline = tokio::time::Instant::now() + limit;
        let mut channel = tokio::time::timeout_at(deadline, self.open_session_channel())
            .await
            .map_err(|_| ProtoError::Transport("Timed out opening the command channel.".into()))??;
        let result = async {
            tokio::time::timeout_at(deadline, channel.exec(true, command))
                .await
                .map_err(|_| ProtoError::Transport("Timed out starting the command.".into()))?
                .map_err(|error| ProtoError::Transport(format!("SSH exec '{command}' failed: {error}")))?;
            if !stdin.is_empty() {
                let data = bytes::Bytes::copy_from_slice(stdin);
                tokio::time::timeout_at(deadline, channel.data_bytes(data))
                    .await
                    .map_err(|_| ProtoError::Transport("Timed out writing command input.".into()))?
                    .map_err(|error| ProtoError::Transport(format!("SSH command input failed: {error}")))?;
            }
            tokio::time::timeout_at(deadline, channel.eof())
                .await
                .map_err(|_| ProtoError::Transport("Timed out closing command input.".into()))?
                .map_err(|error| ProtoError::Transport(format!("SSH command EOF failed: {error}")))?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code = None;
            let mut eof = false;
            loop {
                let message = tokio::time::timeout_at(deadline, channel.wait())
                    .await
                    .map_err(|_| ProtoError::Transport("Timed out reading the command output.".into()))?;
                match message {
                    Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.extend_from_slice(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                        if eof { break; }
                    }
                    Some(ChannelMsg::Eof) => {
                        eof = true;
                        if exit_code.is_some() { break; }
                    }
                    Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
                if stdout.len().saturating_add(stderr.len()) > max_output_bytes {
                    return Err(ProtoError::Transport(format!(
                        "Command output exceeded the {max_output_bytes}-byte limit."
                    )));
                }
            }
            Ok(ExecOutput { exit_code, stdout, stderr })
        }.await;
        if result.is_err() {
            let _ = tokio::time::timeout(Duration::from_millis(250), channel.close()).await;
        }
        result
    }

    pub async fn open_pty_shell(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<Channel<client::Msg>, ProtoError> {
        let channel = self.open_session_channel().await?;
        let eff_cols = if cols > 0 { cols } else { 80 };
        let eff_rows = if rows > 0 { rows } else { 24 };
        channel
            .request_pty(true, term, eff_cols, eff_rows, 0, 0, &[])
            .await
            .map_err(|e| ProtoError::Transport(format!("SSH PTY request failed: {e}")))?;
        channel
            .request_shell(true)
            .await
            .map_err(|e| ProtoError::Transport(format!("SSH shell request failed: {e}")))?;
        Ok(channel)
    }

    /// Opens an interactive PTY shell channel backed by an async actor task for
    /// the embedded terminal in `CommanderService`.
    pub async fn open_pty_shell_session(
        &self,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(PtyShellHandle, tokio::sync::mpsc::UnboundedReceiver<PtyShellEvent>), ProtoError> {
        let mut channel = self.open_pty_shell(term, cols, rows).await?;
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<PtyShellCommand>();
        let (evt_tx, evt_rx) = tokio::sync::mpsc::unbounded_channel::<PtyShellEvent>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_msg = channel.wait() => {
                        match maybe_msg {
                            Some(ChannelMsg::Data { data }) => {
                                let _ = evt_tx.send(PtyShellEvent::Data(data.to_vec()));
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let _ = evt_tx.send(PtyShellEvent::Data(data.to_vec()));
                            }
                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                let _ = evt_tx.send(PtyShellEvent::ExitStatus(exit_status));
                            }
                            // A pty and a shell are the only requests this
                            // channel ever makes, so a refusal is a refusal to
                            // run an interactive shell at all - most often
                            // `PermitTTY no`, a shell of /sbin/nologin, or a
                            // ForceCommand that will not allocate one.
                            Some(ChannelMsg::Failure) => {
                                let _ = evt_tx.send(PtyShellEvent::Failed(
                                    "The server refused to start an interactive shell on this \
                                     connection (a pseudo-terminal may be disabled for this \
                                     account)."
                                        .to_string(),
                                ));
                                // No Close follows a refusal - the server leaves
                                // the channel open - so the actor ends itself.
                                break;
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                let _ = evt_tx.send(PtyShellEvent::Closed);
                                break;
                            }
                            _ => {}
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(PtyShellCommand::Write(bytes)) => {
                                if !bytes.is_empty() && channel.data(&bytes[..]).await.is_err() {
                                    let _ = evt_tx.send(PtyShellEvent::Closed);
                                    break;
                                }
                            }
                            Some(PtyShellCommand::Resize { cols, rows }) => {
                                let c = if cols > 0 { cols } else { 80 };
                                let r = if rows > 0 { rows } else { 24 };
                                let _ = channel.window_change(c, r, 0, 0).await;
                            }
                            Some(PtyShellCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                let _ = evt_tx.send(PtyShellEvent::Closed);
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok((PtyShellHandle { tx: cmd_tx }, evt_rx))
    }

    /// Whether the transport behind this connection is gone.
    ///
    /// A shell that is exited closes its own channel and leaves the connection
    /// open; a host that shuts down closes the connection, and every channel
    /// multiplexed over it - an SFTP session included - is dead with it. This
    /// reads the flag the SSH session sets when it ends and probes nothing: a
    /// question sent to a peer that is no longer there is only a timeout
    /// somebody has to wait for.
    ///
    /// The answer is `false` while an operation in flight holds the handle,
    /// which is the conservative one - a connection that is busy is not gone -
    /// and the caller asks again at the next poll.
    pub fn is_closed(&self) -> bool {
        self.handle
            .try_lock()
            .map(|guard| guard.is_closed())
            .unwrap_or(false)
    }

    /// Keep the SSH transports used to reach this endpoint alive with it.
    pub(crate) fn attach_jump_parents(&mut self, parents: Vec<SshConnection>) {
        self.jump_parents = parents;
    }

    pub async fn disconnect(&self) -> Result<(), ProtoError> {
        let result = self.disconnect_current().await;
        for parent in self.jump_parents.iter().rev() {
            let _ = parent.disconnect_current().await;
        }
        result
    }

    async fn disconnect_current(&self) -> Result<(), ProtoError> {
        let guard = self.handle.lock().await;
        if guard.is_closed() {
            return Ok(());
        }
        let res = guard
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
            .map_err(|e| ProtoError::Transport(format!("SSH disconnect error: {e}")));
        for _ in 0..40 {
            if guard.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        res
    }
}

/// Builds the `russh` client configuration used for authenticated SSH sessions.
///
/// Active SSH keepalives (`keepalive@openssh.com` with `want_reply = true`) are
/// used instead of `inactivity_timeout`: in `russh`, `inactivity_timeout` is not
/// reset when `keepalive_timer` elapses, so waking from a mobile app-switch or
/// brief OS suspend >= `inactivity_timeout` immediately fails `flush_or_timeout`
/// with `InactivityTimeout` before the server's keepalive response can arrive.
fn build_russh_client_config() -> client::Config {
    // `client::Config` is `#[non_exhaustive]` in russh 0.67, so it cannot be
    // built with a struct literal here; start from the default and set fields.
    let mut config = client::Config::default();
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(Duration::from_secs(20));
    config.keepalive_max = 6;
    config.nodelay = true;
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_V2_ENCRYPTED_PPK: &str = "\
PuTTY-User-Key-File-2: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-v2
Public-Lines: 1
AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk
Private-Lines: 1
Y9f+qSB5FZfq2THk/c3+YDp7WUUEInGl7poCWM0H3hZSKKSrhvXEZOFcav7qc/bk
Private-MAC: 1459a716b2ebdea871aa101e3a6fe0801798df2f
";

    #[test]
    fn load_private_key_text_decodes_encrypted_ppk_and_computes_fingerprints() {
        assert!(load_private_key_text(ED25519_V2_ENCRYPTED_PPK, Some("wrong")).is_err());
        let key =
            load_private_key_text(ED25519_V2_ENCRYPTED_PPK, Some("secret-ppk")).expect("load PPK");
        let (alg, sha256_fp, md5_fp) =
            compute_ssh_fingerprints(key.public_key()).expect("fingerprints");
        assert_eq!(alg, "ssh-ed25519");
        assert!(sha256_fp.starts_with("SHA256:"));
        assert!(md5_fp.starts_with("MD5:"));
    }

    #[test]
    fn russh_client_config_uses_keepalive_probes_without_blind_inactivity_cutoff() {
        let cfg = build_russh_client_config();
        assert_eq!(
            cfg.inactivity_timeout, None,
            "blind inactivity_timeout kills healthy SSH terminals after mobile suspend/app-switch"
        );
        assert_eq!(cfg.keepalive_interval, Some(Duration::from_secs(20)));
        assert_eq!(cfg.keepalive_max, 6);
        assert!(cfg.nodelay);
    }
}

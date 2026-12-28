//! RDP connection negotiation over a destination-bound, verified transport.
//!
//! Used by the in-app viewer through the service bridge.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ironrdp_cliprdr::backend::{ClipboardMessage, ClipboardMessageProxy};
use ironrdp_connector::{ClientConnector, Config, ConnectionOutcome, ConnectionResult, Credentials};
use ironrdp_tokio::{MovableTokioFramed, NetworkClient};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::rdp_transport::{RdpSessionStream, RdpStream};
use crate::{rdp_tls, ProtoError};

/// Bound negotiated framebuffer allocations and service frame transfers.
pub const MAX_RDP_PIXELS: u32 = 2_097_152;

/// One redirected local directory, announced to the server as a drive.
#[derive(Debug, Clone)]
pub struct RdpDriveMapping {
    pub device_id: u32,
    pub name: String,
    pub root: PathBuf,
    pub read_only: bool,
}

/// Where remote audio playback goes (`.rdp` `audiomode` semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RdpAudioPlayback {
    /// Play on this client (`audiomode:i:0`, the usual default).
    #[default]
    Client,
    /// Leave audio playing on the server (`audiomode:i:1`).
    Server,
    /// Play nowhere (`audiomode:i:2`).
    Disabled,
}

impl RdpAudioPlayback {
    /// Map a raw `rdp_audio_mode` setting (0..=3) onto a playback target.
    pub fn from_setting(value: Option<u8>) -> Self {
        match value {
            Some(1) => Self::Server,
            Some(2) | Some(3) => Self::Disabled,
            _ => Self::Client,
        }
    }

    fn connector_mode(self) -> ironrdp_connector::AudioPlaybackMode {
        match self {
            Self::Client => ironrdp_connector::AudioPlaybackMode::Client,
            Self::Server => ironrdp_connector::AudioPlaybackMode::Server,
            Self::Disabled => ironrdp_connector::AudioPlaybackMode::Disabled,
        }
    }
}

/// Static/dynamic channel features attached to one connection attempt.
///
/// Every feature here is attempted when requested; a server that refuses a
/// channel surfaces the refusal in logs and the session continues without
/// that channel instead of the connection being refused up front.
#[derive(Debug, Clone)]
pub struct RdpChannelOptions {
    /// OS clipboard <-> remote clipboard synchronization (CLIPRDR).
    pub clipboard: bool,
    /// Remote audio playback target.
    pub audio_playback: RdpAudioPlayback,
    /// Microphone capture advertisement (MS-RDPEAI dynamic channel).
    pub audio_capture: bool,
    /// Local directories announced as drives (RDPDR).
    pub drives: Vec<RdpDriveMapping>,
    /// EGFX graphics pipeline + Display Control dynamic channels. The
    /// display-control channel is also what makes dynamic resize possible.
    pub egfx: bool,
}

impl Default for RdpChannelOptions {
    fn default() -> Self {
        Self {
            clipboard: true,
            audio_playback: RdpAudioPlayback::default(),
            audio_capture: false,
            drives: Vec::new(),
            egfx: true,
        }
    }
}

impl RdpChannelOptions {
    /// Channels-off variant: no clipboard, audio, drives, or EGFX.
    pub fn desktop_only() -> Self {
        Self {
            clipboard: false,
            audio_playback: RdpAudioPlayback::Disabled,
            audio_capture: false,
            drives: Vec::new(),
            egfx: false,
        }
    }

    /// Reflect these options in the connector [`Config`] before negotiation.
    pub fn apply(&self, config: &mut Config) {
        config.audio_playback_mode = Some(self.audio_playback.connector_mode());
        config.enable_audio_capture = self.audio_capture && cfg!(not(target_os = "android"));
        config.support_dyn_vc_gfx_protocol = self.egfx;
    }
}

/// The parts of a Server Redirection PDU needed to follow it. Carries no
/// loggable secrets beyond what the caller already holds as credentials;
/// the password blob is forwarded to the target, never persisted.
#[derive(Debug, Clone)]
pub struct RdpRedirect {
    pub session_id: u32,
    pub target_host: Option<String>,
    pub target_name: Option<String>,
    pub load_balance_info: Option<Vec<u8>>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub password: Option<Vec<u8>>,
    pub password_pk_encrypted: bool,
    pub redirection_guid: Option<Vec<u8>>,
}

impl RdpRedirect {
    fn from_pdu(pdu: &ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu) -> Self {
        // Direct connections prefer addresses for dialing (as mstsc does);
        // the FQDN is kept for naming/TLS when a name was provided.
        let target_host = pdu
            .target_net_address
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| pdu.target_net_addresses.as_ref().and_then(|addrs| addrs.first().cloned()))
            .or_else(|| pdu.target_fqdn.clone().filter(|s| !s.is_empty()))
            .or_else(|| pdu.target_netbios_name.clone().filter(|s| !s.is_empty()));
        Self {
            session_id: pdu.session_id,
            target_host,
            target_name: pdu.target_fqdn.clone().filter(|s| !s.is_empty()),
            load_balance_info: pdu.load_balance_info.clone(),
            username: pdu.username.clone(),
            domain: pdu.domain.clone(),
            password: pdu.password.clone(),
            password_pk_encrypted: pdu
                .flags
                .contains(ironrdp_pdu::rdp::server_redirection::ServerRedirectionFlags::PASSWORD_IS_PK_ENCRYPTED),
            redirection_guid: pdu.redirection_guid.clone(),
        }
    }

    /// Validate+decode the opaque load-balancing bytes into an X.224 routing token.
    fn routing_token(&self) -> Result<Option<String>, ProtoError> {
        let Some(info) = &self.load_balance_info else { return Ok(None) };
        let token = info.strip_suffix(b"\r\n").unwrap_or(info);
        let token = token.strip_suffix(b"\0").unwrap_or(token);
        let valid = !token.is_empty()
            && token.len() <= ironrdp_pdu::nego::MAX_ROUTING_TOKEN_LENGTH
            && token.iter().all(|byte| (0x20..=0x7E).contains(byte));
        if !valid {
            warn!("RDP redirection load-balancing information is not a valid routing token; the follow attempt stops here");
            return Err(ProtoError::Transport(
                "RDP redirection load-balancing information is not a valid routing token.".into(),
            ));
        }
        match String::from_utf8(token.to_vec()) {
            Ok(value) => Ok(Some(value)),
            Err(error) => Err(ProtoError::Transport(format!("RDP redirection routing token is not UTF-8: {error}"))),
        }
    }
}

/// Failure of one negotiation attempt, including a followable redirection.
#[derive(Debug)]
pub enum NegotiateFailure {
    /// The attempt failed; the inner error describes the server/local cause.
    Failed(ProtoError),
    /// The server redirected the session; the caller may redial the target.
    Redirected(Box<RdpRedirect>),
}

impl std::fmt::Display for NegotiateFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "{error}"),
            Self::Redirected(redirect) => write!(
                f,
                "RDP server redirected the session (id {}) to {}",
                redirect.session_id,
                redirect.target_host.as_deref().unwrap_or("the same server")
            ),
        }
    }
}

impl std::error::Error for NegotiateFailure {}

impl From<ProtoError> for NegotiateFailure {
    fn from(error: ProtoError) -> Self {
        Self::Failed(error)
    }
}

/// Construct the minimal NLA-first desktop configuration. Channels are
/// attached by [`negotiate_with_channels`] from [`RdpChannelOptions`];
/// RemoteApp and multitransport remain unadvertised.
#[allow(deprecated)]
pub fn desktop_config(username: String, password: String, domain: Option<String>, width: u16, height: u16) -> Config {
    Config {
        credentials: Credentials::UsernamePassword { username, password },
        domain,
        enable_tls: false,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: ironrdp_connector::DesktopSize { width, height },
        monitor_layout: None,
        bitmap: None,
        client_build: 0,
        client_name: "SSHBoss".to_owned(),
        client_dir: String::new(),
        platform: match sshboss_platform::host_platform() {
            sshboss_types::HostPlatform::Windows => MajorPlatformType::WINDOWS,
            sshboss_types::HostPlatform::Android => MajorPlatformType::ANDROID,
            sshboss_types::HostPlatform::Linux | sshboss_types::HostPlatform::Unknown => {
                MajorPlatformType::UNIX
            }
        },
        // Server pointer updates are processed and software-rendered into
        // the framebuffer (see `pointer_software_rendering` below), so the
        // viewer shows the server's cursor shapes instead of only the
        // browser's local cursor.
        enable_server_pointer: true,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        audio_playback_mode: Some(ironrdp_connector::AudioPlaybackMode::Disabled),
        compression_type: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
    }
}

/// Apply the saved/per-open desktop display options to a connector config:
/// the requested bitmap color depth and bulk-compression advertisement.
///
/// Supported depths are 8, 15, 16, 24 and 32 (8-bit sessions are decoded
/// through the session palette); [`negotiate_with_channels`] refuses any
/// other depth before any byte is sent. Compression
/// advertises RDP 6.1 bulk compression; the negotiated type comes back on
/// the connection result and the session stage decompresses with it.
pub fn apply_desktop_options(config: &mut Config, color_depth: Option<u8>, compression: bool) {
    if let Some(depth) = color_depth {
        config.bitmap = Some(ironrdp_connector::BitmapConfig {
            color_depth: u32::from(depth),
            lossy_compression: false,
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: false,
        });
    }
    if compression {
        config.compression_type = Some(CompressionType::Rdp61);
    }
}

/// Request a RemoteApp session launching `program` on the server. The
/// server must advertise the Rail and Window List capability sets for
/// negotiation to engage RemoteApp mode; the session layer then composites
/// server windows into the viewer surface.
pub fn apply_remote_app(config: &mut Config, program: &str) {
    config.remote_application_mode = true;
    config.rail_support_level = RailSupportLevel::SUPPORTED;
    config.alternate_shell = program.to_owned();
}

/// A successfully negotiated session; the owner must drive its active stage
/// and close the stream when the viewer or owning tab closes.
pub struct RdpConnection {
    pub result: ConnectionResult,
    pub framed: MovableTokioFramed<RdpSessionStream>,
    /// Whether RemoteApp mode was requested and the server negotiated
    /// Window List support, so windowing orders and window surfaces are
    /// composited into the viewer surface by the session layer.
    pub remote_app: bool,
    /// Local OS clipboard events waiting to be applied to the stage.
    clipboard_messages: Option<mpsc::Receiver<ClipboardMessage>>,
    /// Dynamic-channel messages produced outside the packet loop (microphone capture).
    dvc_messages: Option<mpsc::Receiver<Vec<ironrdp_svc::SvcMessage>>>,
    /// Owns the native clipboard integration; must outlive the session.
    _clipboard_keepalive: Option<sshboss_platform::rdp_backends::RdpClipboardKeepalive>,
}

impl RdpConnection {
    pub fn supports_unicode_input(&self) -> bool {
        self.result.input_flags.contains(ironrdp_pdu::rdp::capability_sets::InputFlags::UNICODE)
    }

    /// Detach the local-clipboard event receiver (one consumer only).
    pub fn take_clipboard_messages(&mut self) -> Option<mpsc::Receiver<ClipboardMessage>> {
        self.clipboard_messages.take()
    }

    /// Detach the outbound dynamic-channel message receiver (one consumer only).
    pub fn take_dvc_messages(&mut self) -> Option<mpsc::Receiver<Vec<ironrdp_svc::SvcMessage>>> {
        self.dvc_messages.take()
    }
}

/// Forwards native-clipboard events into the session actor queue.
#[derive(Clone, Debug)]
struct SessionClipboardProxy {
    tx: mpsc::Sender<ClipboardMessage>,
}

impl ClipboardMessageProxy for SessionClipboardProxy {
    fn send_clipboard_message(&self, message: ClipboardMessage) {
        if self.tx.try_send(message).is_err() {
            warn!("RDP clipboard event dropped: the session queue is full or closed");
        }
    }
}

/// The active stage composites EGFX surfaces itself; this handler only has
/// to exist for the pipeline client the stage drives.
#[derive(Debug)]
struct SessionGraphicsHandler;

impl ironrdp_egfx::client::GraphicsPipelineHandler for SessionGraphicsHandler {}

fn monotonic_clock() -> ironrdp_rdpsnd::client::Clock {
    let origin = std::time::Instant::now();
    Box::new(move || origin.elapsed())
}

// External authentication proxy requests must not silently bypass a configured
// SSH route. NTLM-based CredSSP does not need an auxiliary network client. Any
// future auxiliary implementation needs explicit routing, timeouts and response
// limits.
struct NoAuxiliaryNetwork;

impl NetworkClient for NoAuxiliaryNetwork {
    async fn send(
        &mut self,
        _request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("External authentication network requests are not supported"))
    }
}

/// Negotiate RDP with verified TLS and an explicitly selected security mode, then return the
/// authenticated stream. The caller must provide an already-connected stream
/// and keep the associated SSH/tab lifecycle under its control. No automatic
/// security downgrade or auxiliary network traffic is allowed; standard RDP
/// security runs only when explicitly selected (and is warned about). Requested channels (clipboard, audio, drives, EGFX)
/// are attached and attempted; a server refusing one is logged and the
/// session continues without it. A server redirection completes as
/// [`NegotiateFailure::Redirected`] so the caller can redial the target
/// through the same verified route. Any failure or cancellation drops the
/// stream.
///
/// The full handshake has one deadline. Credentials are passed to IronRDP;
/// they must never be logged or persisted by the caller. Some authentication
/// providers may retain internal copies until their state is dropped.
pub async fn negotiate_with_channels(
    stream: RdpStream,
    config: Config,
    channels: &RdpChannelOptions,
    redirect: Option<&RdpRedirect>,
    additional_ca: Option<&[u8]>,
    timeout: Duration,
) -> Result<RdpConnection, NegotiateFailure> {
    let size = config.desktop_size;
    let remote_app_requested = config.remote_application_mode;
    // Exactly one security mode must be selected: one enhanced mode (NLA or
    // TLS-only), or standard RDP security on its own. TLS-only is an explicit
    // compatibility choice, never an automatic fallback from NLA, and no mode
    // ever falls back to another after a failed attempt. Standard RDP
    // security is unencrypted (the client library supports only the
    // no-encryption variant), so it is attempted only when explicitly
    // selected and always with a warning. Multitransport is not advertised
    // by this connector, so a configuration asking for it is refused rather
    // than silently renegotiated. RemoteApp mode is advertised when a
    // program is configured; the session composites server windows into
    // the viewer surface.
    let standard = config.enable_standard_rdp_security;
    if standard && (config.enable_credssp || config.enable_tls) {
        return Err(NegotiateFailure::Failed(ProtoError::Transport(
            "Standard RDP security cannot be combined with TLS or CredSSP.".into())));
    }
    if standard {
        warn!("RDP connection uses standard RDP security (PROTOCOL_RDP): no TLS and no CredSSP — credentials and session traffic are unencrypted on this transport. Use only on a trusted network");
    }
    if config.remote_application_mode {
        info!("RDP RemoteApp mode requested; server windows will be composited into the viewer surface");
    }
    if config.multitransport_flags.is_some() {
        warn!("RDP multitransport requested but no UDP sideband transport is attached; refusing the attempt");
    }
    if remote_app_requested && config.alternate_shell.trim().is_empty() {
        return Err(NegotiateFailure::Failed(ProtoError::Transport(
            "RemoteApp mode requires a program to launch.".into())));
    }
    if let Some(bitmap) = &config.bitmap {
        if !matches!(bitmap.color_depth, 8 | 15 | 16 | 24 | 32) {
            return Err(NegotiateFailure::Failed(ProtoError::Transport(format!(
                "Unsupported RDP color depth {} (supported: 8, 15, 16, 24, 32).",
                bitmap.color_depth
            ))));
        }
    }
    if (!standard && config.enable_credssp == config.enable_tls) ||
        !matches!(&config.credentials, Credentials::UsernamePassword { .. }) ||
        size.width == 0 || size.height == 0 || size.width > 8192 || size.height > 8192 ||
        u32::from(size.width) * u32::from(size.height) > MAX_RDP_PIXELS ||
        config.multitransport_flags.is_some()
    {
        return Err(NegotiateFailure::Failed(ProtoError::Transport("Unsupported or unsafe RDP configuration.".into())));
    }
    let destination = stream.server_name().to_owned();
    let connect = async move {
        // An SSH direct-tcpip channel does not expose the client's local socket
        // address. The client-info address is informational, not the identity
        // used for authentication.
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut connector = ClientConnector::new(config, client_addr);
        if let Some(redirect) = redirect {
            if let Some(token) = redirect.routing_token()? {
                connector = connector.with_load_balance_info(token);
            }
            // An encrypted redirection password is presented through RDSTLS
            // with its GUID; a plain one travels as the Client Info cookie.
            if redirect.password_pk_encrypted {
                match (&redirect.redirection_guid, &redirect.password) {
                    (Some(guid), Some(password)) if !guid.is_empty() && !password.is_empty() => {
                        info!("following RDP redirection with an RDSTLS password (session {})", redirect.session_id);
                        connector = connector.with_rdstls_redirection(guid.clone(), password.clone());
                    }
                    _ => warn!("RDSTLS redirection carries no usable GUID/password; following with the original credentials (session {})", redirect.session_id),
                }
            } else if let Some(password) = &redirect.password {
                if !password.is_empty() {
                    connector = connector.with_redirection_password_cookie(password.clone());
                }
            }
        }

        // Clipboard synchronization (attempted; failures degrade to a stub).
        let (clipboard_tx, clipboard_rx) = mpsc::channel(64);
        let mut clipboard_keepalive: Option<sshboss_platform::rdp_backends::RdpClipboardKeepalive> = None;
        if channels.clipboard {
            let proxy = SessionClipboardProxy { tx: clipboard_tx.clone() };
            let (factory, guard) = sshboss_platform::rdp_backends::rdp_clipboard_factory(proxy);
            clipboard_keepalive = guard;
            let backend = factory.build_cliprdr_backend();
            connector = connector.with_static_channel(ironrdp_cliprdr::Cliprdr::new(backend));
            debug!("RDP clipboard channel attached");
        }

        // Audio playback on this client (static RDPSND channel).
        if channels.audio_playback == RdpAudioPlayback::Client {
            let (handler, native_audio) = sshboss_platform::rdp_backends::rdp_audio_playback_handler();
            if !native_audio {
                warn!("RDP audio playback negotiated with a no-op backend on this platform; remote audio will be received and discarded");
            }
            connector = connector.with_static_channel(
                ironrdp_rdpsnd::client::Rdpsnd::new(handler).with_clock(monotonic_clock()),
            );
            debug!("RDP audio playback channel attached");
        }

        // Dynamic channels: EGFX graphics + Display Control (resize), and
        // the microphone capture listener when requested.
        let (dvc_tx, dvc_rx) = mpsc::channel(64);
        if channels.egfx || channels.audio_capture {
            let mut drdynvc = ironrdp_dvc::DrdynvcClient::new();
            if channels.egfx {
                drdynvc = drdynvc
                    .with_dynamic_channel(ironrdp_displaycontrol::client::DisplayControlClient::new(|_| Ok(Vec::new())))
                    .with_dynamic_channel(ironrdp_egfx::client::GraphicsPipelineClient::new(
                        Box::new(SessionGraphicsHandler),
                        None,
                    ));
            }
            if channels.audio_capture {
                if sshboss_platform::rdp_backends::rdp_audio_capture_available() {
                    drdynvc = drdynvc.with_listener(
                        sshboss_platform::rdp_backends::RdpAudioCaptureListener::new(dvc_tx.clone()),
                    );
                } else {
                    warn!("RDP microphone capture is unavailable on this platform; the attempt is logged and skipped");
                }
            }
            connector = connector.with_static_channel(drdynvc);
            debug!("RDP dynamic channel container attached (egfx={}, capture={})", channels.egfx, channels.audio_capture);
        }

        // Drive redirection.
        if !channels.drives.is_empty() {
            let drive_specs: Vec<(u32, String, PathBuf, bool)> = channels
                .drives
                .iter()
                .map(|drive| (drive.device_id, drive.name.clone(), drive.root.clone(), drive.read_only))
                .collect();
            match sshboss_platform::rdp_backends::rdp_drive_channel(&drive_specs) {
                Some(rdpdr) => {
                    connector = connector.with_static_channel(rdpdr);
                    debug!("RDP drive redirection attached for {} drive(s)", channels.drives.len());
                }
                None => warn!("RDP drive redirection could not be built; continuing without drives"),
            }
        }

        let mut framed = MovableTokioFramed::new(stream);
        let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await
            .map_err(|_| NegotiateFailure::Failed(ProtoError::Transport("RDP security negotiation failed or the selected security mode is unsupported.".into())))?;
        let (stream, leftover) = framed.into_inner();
        if !leftover.is_empty() {
            return Err(NegotiateFailure::Failed(ProtoError::Transport("Unexpected data before the RDP security upgrade.".into())));
        }
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let (session_stream, public_key) = if standard {
            // Standard RDP security has no TLS upgrade step; the negotiated
            // stream continues unencrypted (warned about above).
            (RdpSessionStream::Plain(stream), Vec::new())
        } else {
            let (tls, public_key) = rdp_tls::upgrade_rdp(stream, additional_ca).await.map_err(NegotiateFailure::Failed)?;
            (RdpSessionStream::Tls(Box::new(tls)), public_key)
        };
        let mut framed = MovableTokioFramed::new(session_stream);
        let mut network = NoAuxiliaryNetwork;
        let outcome = ironrdp_tokio::connect_finalize(
            upgraded, connector, &mut framed, &mut network, destination.into(), public_key, None,
        ).await.map_err(|_| NegotiateFailure::Failed(ProtoError::Transport("RDP authentication or connection setup failed.".into())))?;
        let result = match outcome {
            ConnectionOutcome::Connected(result) => result,
            ConnectionOutcome::Redirected(pdu) => {
                let redirect = RdpRedirect::from_pdu(&pdu);
                info!(
                    session_id = redirect.session_id,
                    target = redirect.target_host.as_deref().unwrap_or("(same server)"),
                    target_name = redirect.target_name.as_deref().unwrap_or(""),
                    has_load_balance_info = redirect.load_balance_info.is_some(),
                    password_pk_encrypted = redirect.password_pk_encrypted,
                    "RDP server redirected the session; following the redirection"
                );
                return Err(NegotiateFailure::Redirected(Box::new(redirect)));
            }
        };
        let size = result.desktop_size;
        if size.width == 0 || size.height == 0 || size.width > 8192 || size.height > 8192 ||
            u32::from(size.width) * u32::from(size.height) > MAX_RDP_PIXELS {
            return Err(NegotiateFailure::Failed(ProtoError::Transport("RDP server returned an invalid desktop size.".into())));
        }
        let remote_app = remote_app_requested && result.window_support_level.is_some();
        if remote_app_requested && !remote_app {
            warn!("RDP server did not negotiate Window List support; RemoteApp windows are unavailable in this session");
        }
        Ok(RdpConnection {
            result,
            framed,
            remote_app,
            clipboard_messages: Some(clipboard_rx),
            dvc_messages: Some(dvc_rx),
            _clipboard_keepalive: clipboard_keepalive,
        })
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(NegotiateFailure::Failed(ProtoError::Transport("RDP connection setup timed out.".into()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdp_transport::{self, RdpRoute};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Desktop-only negotiation without a redirect target: the shape every
    /// unit test here needs. `additional_ca` is passed through unchanged.
    async fn negotiate_desktop(
        stream: RdpStream,
        config: Config,
        additional_ca: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<RdpConnection, NegotiateFailure> {
        negotiate_with_channels(stream, config, &RdpChannelOptions::desktop_only(), None, additional_ca, timeout).await
    }

    #[tokio::test]
    async fn nla_negotiation_times_out_and_closes_a_silent_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = [0; 1024];
            assert!(socket.read(&mut data).await.unwrap() > 0);
            assert_eq!(socket.read(&mut data).await.unwrap(), 0);
        });
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let config = desktop_config("user".into(), "password".into(), None, 800, 600);
        assert!(negotiate_desktop(stream, config, None, Duration::from_millis(200)).await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn refuses_an_excessive_requested_frame_before_sending_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let config = desktop_config("user".into(), "password".into(), None, 2049, 1024);
        assert!(negotiate_desktop(stream, config, None, Duration::from_secs(1)).await.is_err());
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn nla_and_tls_only_advertise_separate_security_protocols() {
        for tls_only in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
            if tls_only { config.enable_tls = true; config.enable_credssp = false; config.autologon = true; }
            let negotiation = tokio::spawn(negotiate_desktop(stream, config, None, Duration::from_secs(5)));
            let mut header = [0; 4];
            socket.read_exact(&mut header).await.unwrap();
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            assert!((12..=4096).contains(&length));
            let mut packet = vec![0; length - 4];
            socket.read_exact(&mut packet).await.unwrap();
            let flags = u32::from_le_bytes(packet[packet.len()-4..].try_into().unwrap());
            if tls_only {
                assert_eq!(flags & 1, 1, "TLS must be requested");
                assert_eq!(flags & 10, 0, "NLA must not be requested in TLS-only mode");
            } else {
                assert_eq!(flags & 1, 0, "NLA must not advertise TLS-only fallback");
                assert_ne!(flags & 10, 0, "NLA must be requested");
            }
            negotiation.abort();
        }
    }

    #[tokio::test]
    async fn refuses_insecure_protocol_modes_before_sending_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        config.enable_standard_rdp_security = true;
        assert!(negotiate_desktop(stream, config, None, Duration::from_secs(1)).await.is_err());
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }

    #[test]
    fn desktop_options_set_bitmap_depth_and_compression() {
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        apply_desktop_options(&mut config, None, false);
        assert!(config.bitmap.is_none());
        assert!(config.compression_type.is_none());
        apply_desktop_options(&mut config, Some(24), true);
        assert_eq!(config.bitmap.as_ref().map(|bitmap| bitmap.color_depth), Some(24));
        assert_eq!(config.compression_type, Some(CompressionType::Rdp61));
        apply_desktop_options(&mut config, Some(8), false);
        assert_eq!(config.bitmap.as_ref().map(|bitmap| bitmap.color_depth), Some(8));
    }

    #[tokio::test]
    async fn refuses_unsupported_color_depth_before_sending_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        apply_desktop_options(&mut config, Some(4), false);
        let error = match negotiate_desktop(stream, config, None, Duration::from_secs(1)).await {
            Ok(_) => panic!("unsupported color depth must be refused before sending data"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("color depth"), "{error}");
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn standard_security_is_attempted_when_explicitly_selected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        config.enable_credssp = false;
        config.enable_tls = false;
        config.enable_standard_rdp_security = true;
        config.autologon = true;
        let error = match negotiate_desktop(stream, config, None, Duration::from_secs(1)).await {
            Ok(_) => panic!("a silent server cannot complete negotiation"),
            Err(error) => error.to_string(),
        };
        assert!(!error.contains("Unsupported or unsafe RDP configuration"), "{error}");
        assert!(!error.contains("cannot be combined"), "{error}");
        // Negotiation was attempted (the initiation went out), unlike the
        // up-front refusals above, which send nothing.
        let mut data = [0; 256];
        let received = socket.read(&mut data).await.unwrap();
        assert!(received > 0, "standard-security negotiation sent no bytes");
    }

    #[test]
    fn apply_remote_app_sets_rail_configuration() {
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        apply_remote_app(&mut config, "C:\\Apps\\Example.exe");
        assert!(config.remote_application_mode);
        assert_eq!(config.alternate_shell, "C:\\Apps\\Example.exe");
        assert!(config.rail_support_level.contains(RailSupportLevel::SUPPORTED));
    }

    #[tokio::test]
    async fn remote_app_without_program_is_refused_before_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        config.remote_application_mode = true;
        config.rail_support_level = RailSupportLevel::SUPPORTED;
        let error = match negotiate_desktop(stream, config, None, Duration::from_secs(1)).await {
            Ok(_) => panic!("RemoteApp without a program must be refused"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("requires a program"), "{error}");
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn remote_app_with_program_is_attempted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        apply_remote_app(&mut config, "C:\\Apps\\Example.exe");
        let error = match negotiate_desktop(stream, config, None, Duration::from_secs(1)).await {
            Ok(_) => panic!("a silent server cannot complete negotiation"),
            Err(error) => error.to_string(),
        };
        assert!(!error.contains("requires a program"), "{error}");
        assert!(!error.contains("Unsupported or unsafe RDP configuration"), "{error}");
        // Negotiation was attempted (the initiation went out), unlike the
        // up-front refusal above, which sends nothing.
        let mut data = [0; 256];
        let received = socket.read(&mut data).await.unwrap();
        assert!(received > 0, "RemoteApp negotiation sent no bytes");
    }

    #[tokio::test]
    async fn standard_security_combined_with_tls_is_refused_before_sending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut config = desktop_config("user".into(), "password".into(), None, 800, 600);
        config.enable_tls = true;
        config.enable_standard_rdp_security = true;
        let error = match negotiate_desktop(stream, config, None, Duration::from_secs(1)).await {
            Ok(_) => panic!("mixed security modes must be refused before sending data"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("cannot be combined"), "{error}");
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }
}

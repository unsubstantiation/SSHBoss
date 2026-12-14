//! RDP connection negotiation over a destination-bound, verified transport.
//!
//! Used by the in-app viewer through the service bridge.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ironrdp_connector::{ClientConnector, Config, ConnectionOutcome, ConnectionResult, Credentials};
use ironrdp_tokio::{MovableTokioFramed, NetworkClient};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use tokio_rustls::client::TlsStream;

use crate::rdp_transport::RdpStream;
use crate::{rdp_tls, ProtoError};

/// Bound negotiated framebuffer allocations and service frame transfers.
pub const MAX_RDP_PIXELS: u32 = 2_097_152;

/// Construct the minimal NLA-first desktop configuration. Clipboard, audio,
/// drives, RemoteApp and multitransport are not enabled by this connector.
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
        platform: if cfg!(target_os = "windows") { MajorPlatformType::WINDOWS }
                  else if cfg!(target_os = "android") { MajorPlatformType::ANDROID }
                  else { MajorPlatformType::UNIX },
        enable_server_pointer: false,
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

/// A successfully negotiated session; the owner must drive its active stage
/// and close the stream when the viewer or owning tab closes.
pub struct RdpConnection {
    pub result: ConnectionResult,
    pub framed: MovableTokioFramed<TlsStream<RdpStream>>,
}

impl RdpConnection {
    pub fn supports_unicode_input(&self) -> bool {
        self.result.input_flags.contains(ironrdp_pdu::rdp::capability_sets::InputFlags::UNICODE)
    }
}

// Kerberos and KDC proxy requests must not silently bypass a configured SSH
// route. NTLM-based CredSSP does not need an auxiliary network client. A future
// KDC implementation needs explicit routing, timeouts and response limits.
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
/// and keep the associated SSH/tab lifecycle under its control. No redirection,
/// automatic security downgrade, insecure RDP security or auxiliary KDC network
/// traffic is allowed. Any failure or cancellation drops the stream.
///
/// The full handshake has one deadline. Credentials are passed to IronRDP;
/// they must never be logged or persisted by the caller. Some authentication
/// providers may retain internal copies until their state is dropped.
pub async fn negotiate(
    stream: RdpStream,
    config: Config,
    additional_ca: Option<&[u8]>,
    timeout: Duration,
) -> Result<RdpConnection, ProtoError> {
    let size = config.desktop_size;
    // Exactly one enhanced security mode must be selected. TLS-only is an
    // explicit compatibility choice, never an automatic fallback from NLA.
    if config.enable_credssp == config.enable_tls || config.enable_standard_rdp_security ||
        !matches!(&config.credentials, Credentials::UsernamePassword { .. }) ||
        size.width == 0 || size.height == 0 || size.width > 8192 || size.height > 8192 ||
        u32::from(size.width) * u32::from(size.height) > MAX_RDP_PIXELS ||
        config.enable_audio_capture || config.audio_playback_mode() != ironrdp_connector::AudioPlaybackMode::Disabled ||
        config.multitransport_flags.is_some() ||
        config.remote_application_mode
    {
        return Err(ProtoError::Transport("Unsupported or unsafe RDP configuration.".into()));
    }
    let destination = stream.server_name().to_owned();
    let connect = async move {
        // An SSH direct-tcpip channel does not expose the client's local socket
        // address. The client-info address is informational, not the identity
        // used for authentication.
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut connector = ClientConnector::new(config, client_addr);
        let mut framed = MovableTokioFramed::new(stream);
        let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await
            .map_err(|_| ProtoError::Transport("RDP security negotiation failed or the selected security mode is unsupported.".into()))?;
        let (stream, leftover) = framed.into_inner();
        if !leftover.is_empty() {
            return Err(ProtoError::Transport("Unexpected data before RDP TLS handshake.".into()));
        }
        let (tls, public_key) = rdp_tls::upgrade_rdp(stream, additional_ca).await?;
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let mut framed = MovableTokioFramed::new(tls);
        let mut network = NoAuxiliaryNetwork;
        let outcome = ironrdp_tokio::connect_finalize(
            upgraded, connector, &mut framed, &mut network, destination.into(), public_key, None,
        ).await.map_err(|_| ProtoError::Transport("RDP authentication or connection setup failed.".into()))?;
        let result = match outcome {
            ConnectionOutcome::Connected(result) => result,
            ConnectionOutcome::Redirected(_) => return Err(ProtoError::Transport("RDP server redirection is not supported.".into())),
        };
        let size = result.desktop_size;
        if size.width == 0 || size.height == 0 || size.width > 8192 || size.height > 8192 ||
            u32::from(size.width) * u32::from(size.height) > MAX_RDP_PIXELS {
            return Err(ProtoError::Transport("RDP server returned an invalid desktop size.".into()));
        }
        Ok(RdpConnection { result, framed })
    };
    tokio::time::timeout(timeout, connect).await
        .map_err(|_| ProtoError::Transport("RDP connection setup timed out.".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdp_transport::{self, RdpRoute};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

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
        assert!(negotiate(stream, config, None, Duration::from_millis(200)).await.is_err());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn refuses_an_excessive_requested_frame_before_sending_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = rdp_transport::connect("127.0.0.1", port, RdpRoute::Direct, Duration::from_secs(5)).await.unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        let config = desktop_config("user".into(), "password".into(), None, 2049, 1024);
        assert!(negotiate(stream, config, None, Duration::from_secs(1)).await.is_err());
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
            let negotiation = tokio::spawn(negotiate(stream, config, None, Duration::from_secs(5)));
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
        assert!(negotiate(stream, config, None, Duration::from_secs(1)).await.is_err());
        let mut data = [0; 1];
        assert_eq!(socket.read(&mut data).await.unwrap(), 0);
    }
}

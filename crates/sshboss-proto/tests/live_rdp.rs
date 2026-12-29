//! Opt-in interoperability against the disposable local xrdp CI fixture.
//! The fixture uses verified TLS-only mode, not NLA; never use its credentials elsewhere.
use std::time::Duration;
use std::sync::Arc;
use sshboss_proto::rdp_connector::{
    desktop_config, negotiate_with_channels, NegotiateFailure, RdpChannelOptions, RdpConnection, RdpUdpRequest,
};
use sshboss_proto::rdp_input::RdpInputTranslator;
use sshboss_proto::rdp_session::{RdpSession, RdpUpdate};
use sshboss_proto::rdp_transport::{self, RdpRoute};
use sshboss_proto::ssh::{SshConnectConfig, SshConnection};
use zeroize::Zeroizing;
use serde_json::json;

/// The fixture's own account of a timeout: which condition was unmet is in
/// the panic message, and these log tails say why (window manager, xterm,
/// the focus retries). The workflow also reports them as annotations.
fn fixture_diagnostics() -> String {
    let mut out = String::new();
    for name in ["window-manager.log", "xterm.log", "focus.log"] {
        let path = std::path::Path::new("/tmp/sshboss-live-rdp").join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(20);
                out.push_str(&format!("{name} (last {} of {} lines):\n{}\n", lines.len() - start, lines.len(), lines[start..].join("\n")));
            }
            Err(error) => out.push_str(&format!("{name}: unreadable ({error})\n")),
        }
    }
    if let Ok(result) = std::fs::read("/tmp/sshboss-live-rdp/result") {
        out.push_str(&format!("result file: {:?}\n", String::from_utf8_lossy(&result)));
    }
    out
}

async fn connect(host: &str, ca: Option<&[u8]>, tls_only: bool) -> Result<RdpConnection, NegotiateFailure> {
    let stream = rdp_transport::connect(host, 3389, RdpRoute::Direct, Duration::from_secs(10)).await?;
    let mut config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    if tls_only { config.enable_tls = true; config.enable_credssp = false; config.autologon = true; }
    negotiate_with_channels(stream, config, &RdpChannelOptions::desktop_only(), None, false, None, ca, Duration::from_secs(60)).await
}

async fn connect_rdstls(host: &str, ca: Option<&[u8]>) -> Result<RdpConnection, NegotiateFailure> {
    let stream = rdp_transport::connect(host, 3389, RdpRoute::Direct, Duration::from_secs(10)).await?;
    let mut config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    config.enable_tls = true; config.enable_credssp = false; config.autologon = true;
    negotiate_with_channels(stream, config, &RdpChannelOptions::desktop_only(), None, true, None, ca, Duration::from_secs(60)).await
}

#[tokio::test]
async fn xrdp_verified_tls_frames_and_keyboard() {
    if std::env::var_os("SSHBOSS_LIVE_RDP").is_none() { return; }
    let path = std::path::PathBuf::from(std::env::var_os("SSHBOSS_RDP_CA").expect("xrdp fixture CA path"));
    let ca = std::fs::read(&path).expect("read disposable xrdp CA");
    assert!(connect("127.0.0.1", None, true).await.is_err(), "untrusted server must fail");
    assert!(connect("localhost", Some(&ca), true).await.is_err(), "wrong hostname must fail");
    assert!(connect("127.0.0.1", Some(&ca), false).await.is_err(), "NLA must not downgrade to TLS");
    // RDSTLS initiation: xrdp does not select RDSTLS, so the attempt must
    // be refused rather than silently downgraded to plain TLS. If a future
    // fixture server does select RDSTLS, the connection must report it.
    match connect_rdstls("127.0.0.1", Some(&ca)).await {
        Ok(connection) => {
            assert_eq!(connection.result.selected_protocol, ironrdp_pdu::nego::SecurityProtocol::RDSTLS,
                "RDSTLS initiation connected without RDSTLS selected");
            drop(connection);
        }
        Err(_) => {}
    }
    let connection = connect("127.0.0.1", Some(&ca), true).await.expect("verified TLS-only xrdp connection");
    let mut session = RdpSession::new(connection);
    let mut saw_frame = false;
    if tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            tokio::select! {
                packet = session.read_packet() => match session.process_packet(packet.expect("read xrdp graphics")).await.expect("process xrdp graphics") {
                    RdpUpdate::Frame(frame) => {
                        assert_eq!((frame.width, frame.height), (800, 600));
                        assert_eq!(frame.pixels.len(), 800 * 600 * 4);
                        saw_frame = true;
                    }
                    RdpUpdate::Closed => panic!("xrdp closed before fixture was ready"),
                    RdpUpdate::NoFrame => {}
                },
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            if saw_frame && std::path::Path::new("/tmp/sshboss-live-rdp/ready").exists() { break; }
        }
    }).await.is_err() {
        let ready = std::path::Path::new("/tmp/sshboss-live-rdp/ready").exists();
        panic!("timed out waiting for xrdp desktop and focused fixture (frame={saw_frame}, ready={ready})\n{}", fixture_diagnostics());
    }
    let mut translator = RdpInputTranslator::default();
    for (code, key, down) in [("KeyA", "a", true), ("KeyA", "a", false), ("Enter", "Enter", true), ("Enter", "Enter", false)] {
        session.send_desktop_input(&mut translator, &json!({"type":"key", "code":code, "key":key,
            "down":down, "location":0, "repeat":false})).await.expect("send RDP keyboard input");
    }
    let received = match tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            // Wait for content, not existence: an existing but empty file
            // means no input has landed yet (the service viewer's fixture
            // check polls the same way).
            if let Ok(result) = std::fs::read("/tmp/sshboss-live-rdp/result") {
                if !result.is_empty() { break result; }
            }
            tokio::select! {
                packet = session.read_packet() => {
                    if matches!(session.process_packet(packet.expect("read xrdp after input")).await.expect("process xrdp after input"), RdpUpdate::Closed) {
                        panic!("xrdp closed before processing input");
                    }
                },
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
    }).await {
        Ok(result) => result,
        Err(_) => panic!("timed out waiting for input fixture\n{}", fixture_diagnostics()),
    };
    assert_eq!(received, b"a", "wrong keyboard input");
    drop(session);

    let pin = std::fs::read_to_string(path.with_file_name("ssh-fingerprint")).expect("read disposable SSH host key fingerprint");
    let jump = Arc::new(SshConnection::connect(&SshConnectConfig {
        host: "127.0.0.1".into(), port: 22223, username: "rdptest".into(),
        password: Some(Zeroizing::new("fixture-password".into())),
        pinned_host_key: Some(pin.trim().to_owned()), connect_timeout: Duration::from_secs(10),
        ..Default::default()
    }).await.expect("connect to host-key-pinned SSH jump"));
    let ssh_stream = rdp_transport::connect("localhost", 3389, RdpRoute::Ssh(jump.clone()), Duration::from_secs(10)).await.expect("open SSH channel to xrdp");
    let mut tls_config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    tls_config.enable_tls = true; tls_config.enable_credssp = false; tls_config.autologon = true;
    assert!(negotiate_with_channels(ssh_stream, tls_config, &RdpChannelOptions::desktop_only(), None, false, None, Some(&ca), Duration::from_secs(30)).await.is_err(),
        "SSH must not replace the RDP certificate identity");
    let ssh_stream = rdp_transport::connect("127.0.0.1", 3389, RdpRoute::Ssh(jump.clone()), Duration::from_secs(10)).await.expect("open verified SSH channel to xrdp");
    let mut tls_config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    tls_config.enable_tls = true; tls_config.enable_credssp = false; tls_config.autologon = true;
    let connection = negotiate_with_channels(ssh_stream, tls_config, &RdpChannelOptions::desktop_only(), None, false, None, Some(&ca), Duration::from_secs(60)).await.expect("verified TLS over SSH to xrdp");
    let mut session = RdpSession::new(connection);
    let frame = match tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match session.next().await.expect("read xrdp graphics over SSH") {
                RdpUpdate::Frame(frame) => break frame,
                RdpUpdate::Closed => panic!("xrdp closed over SSH before its first frame"),
                RdpUpdate::NoFrame => {}
            }
        }
    }).await {
        Ok(frame) => frame,
        Err(_) => panic!("timed out waiting for xrdp frame over SSH\n{}", fixture_diagnostics()),
    };
    assert_eq!((frame.width, frame.height), (800, 600));
    drop(session);

    // Resize phase: with the EGFX/Display Control channels attached, asking
    // for a new desktop size makes xrdp answer with Deactivate All and a
    // reactivation at the new size, exercising the
    // Deactivation-Reactivation Sequence against a live server. A pointer
    // move first exercises server pointer updates, which the session
    // software-renders into the framebuffer when the server sends them.
    let mut egfx_config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    egfx_config.enable_tls = true; egfx_config.enable_credssp = false; egfx_config.autologon = true;
    let mut egfx_channels = RdpChannelOptions::desktop_only();
    egfx_channels.egfx = true;
    let egfx_stream = rdp_transport::connect("127.0.0.1", 3389, RdpRoute::Direct, Duration::from_secs(10)).await.expect("open EGFX resize-phase stream");
    // Advertise the reliable-UDP multitransport sideband on this direct
    // route: xrdp does not implement RDPEUDP, so it must either ignore the
    // advertisement or decline the bootstrap — either way the connection
    // and EGFX frames flow over TCP.
    let multitransport = egfx_stream.peer_addr().map(|peer| RdpUdpRequest { peer, server_name: "127.0.0.1".into() });
    let connection = negotiate_with_channels(egfx_stream, egfx_config, &egfx_channels, None, false, multitransport, Some(&ca), Duration::from_secs(60)).await.expect("verified TLS EGFX connection");
    let mut session = RdpSession::new(connection);
    let mut translator = RdpInputTranslator::default();
    // Progress state, reported in the timeout panic so a failure says
    // which stage stalled: no initial frame, pointer never accepted, the
    // Display Control resize never accepted (`Ok(false)` or an error), or
    // the resize was accepted but the server never reactivated.
    let mut saw_initial_frame = false;
    let mut frames_seen: u32 = 0;
    let mut last_frame_size: Option<(u16, u16)> = None;
    let mut pointer_sent = false;
    let mut pointer_attempts = 0;
    let mut resize_attempts = 0;
    let mut resize_accepted = false;
    let mut resize_last_outcome = "not attempted".to_string();
    let mut saw_resized_frame = false;
    if tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            // Read with a short bound instead of selecting against a sleep:
            // a biased select that always prefers packets can starve the
            // branch that sends the pointer move and the resize request
            // whenever the server keeps sending frames. `read_packet` is
            // cancellation-safe, and no packet is pending while the timed-out
            // branch runs, so input and resize writes are safe there.
            match tokio::time::timeout(Duration::from_millis(200), session.read_packet()).await {
                Ok(packet) => match session.process_packet(packet.expect("read xrdp graphics in resize phase")).await.expect("process xrdp graphics in resize phase") {
                    RdpUpdate::Frame(frame) => {
                        frames_seen += 1;
                        let size = (frame.width, frame.height);
                        last_frame_size = Some(size);
                        if size == (800, 600) && !saw_initial_frame {
                            saw_initial_frame = true;
                            eprintln!("resize phase: first 800x600 frame received");
                        }
                        if size == (1024, 768) { saw_resized_frame = true; break; }
                    }
                    RdpUpdate::Closed => panic!("xrdp closed during the resize phase"),
                    RdpUpdate::NoFrame => {}
                },
                Err(_) => {
                    // Wait for the first frame before sending input: until
                    // the server is actually painting, capability exchange
                    // may be incomplete and the server can refuse or drop
                    // both the pointer move and the resize request.
                    if !saw_initial_frame {
                        continue;
                    }
                    if !pointer_sent {
                        pointer_attempts += 1;
                        if session.send_desktop_input(&mut translator, &json!({"type":"pointer", "x":400, "y":300})).await.is_ok() {
                            pointer_sent = true;
                            eprintln!("resize phase: pointer move accepted after {pointer_attempts} attempt(s)");
                        }
                    } else if !resize_accepted {
                        // Send the resize until the session reports it was
                        // written (`Ok(true)`), then wait for the server's
                        // Deactivate All reactivation without re-sending:
                        // repeated resize PDUs while a reactivation is in
                        // flight are at best ignored and can wedge a server
                        // that queues them.
                        resize_attempts += 1;
                        match session.resize(1024, 768).await {
                            Ok(true) => {
                                resize_accepted = true;
                                resize_last_outcome = "accepted".to_string();
                                eprintln!("resize phase: resize to 1024x768 accepted after {resize_attempts} attempt(s)");
                            }
                            Ok(false) => resize_last_outcome = "not ready (Ok(false))".to_string(),
                            Err(error) => resize_last_outcome = format!("error: {error:?}"),
                        }
                    }
                }
            }
        }
    }).await.is_err() {
        panic!("timed out waiting for xrdp to reactivate at 1024x768 after resize (saw_initial_frame={saw_initial_frame}, frames_seen={frames_seen}, last_frame_size={last_frame_size:?}, pointer_sent={pointer_sent}, pointer_attempts={pointer_attempts}, resize_attempts={resize_attempts}, resize_accepted={resize_accepted}, resize_last_outcome={resize_last_outcome})\n{}", fixture_diagnostics());
    }
    assert!(saw_resized_frame, "xrdp never sent a frame at the resized desktop size");
    drop(session);
    jump.disconnect().await.expect("disconnect SSH jump");
}

/// Opt-in interop against a real Microsoft RDP server (the Windows CI
/// fixture in windows-rdp-integration.yml). Unlike the xrdp fixture this
/// exercises a production server stack: verified TLS (the fixture
/// exports its server certificate as the CA), capability exchange, and
/// first frames at the requested desktop size. Gated on
/// SSHBOSS_RDP_WINDOWS_HOST so ordinary runs skip it.
#[tokio::test]
async fn windows_rdp_verified_tls_frames() {
    let Some(host) = std::env::var_os("SSHBOSS_RDP_WINDOWS_HOST") else { return; };
    let user = std::env::var("SSHBOSS_RDP_WINDOWS_USER").expect("windows fixture user");
    let password = std::env::var("SSHBOSS_RDP_WINDOWS_PASSWORD").expect("windows fixture password");
    let path = std::path::PathBuf::from(std::env::var_os("SSHBOSS_RDP_CA").expect("windows fixture CA path"));
    let ca = std::fs::read(&path).expect("read windows fixture CA");
    let stream = rdp_transport::connect(&host.to_string_lossy(), 3389, RdpRoute::Direct, Duration::from_secs(10))
        .await.expect("open stream to windows RDP");
    let mut config = desktop_config(user, password, None, 800, 600);
    config.enable_tls = true;
    config.enable_credssp = false;
    config.autologon = true;
    let connection = negotiate_with_channels(stream, config, &RdpChannelOptions::desktop_only(), None, false, None, Some(&ca), Duration::from_secs(60))
        .await.expect("verified TLS connection to windows RDP");
    let mut session = RdpSession::new(connection);
    let mut saw_frame = false;
    let result = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            tokio::select! {
                packet = session.read_packet() => match session.process_packet(packet.expect("read windows graphics")).await.expect("process windows graphics") {
                    RdpUpdate::Frame(frame) => {
                        assert_eq!((frame.width, frame.height), (800, 600));
                        saw_frame = true;
                        break;
                    }
                    RdpUpdate::Closed => panic!("windows RDP closed before its first frame"),
                    RdpUpdate::NoFrame => {}
                },
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }).await;
    assert!(result.is_ok() && saw_frame, "timed out waiting for a windows RDP frame");
    drop(session);
}

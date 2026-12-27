//! Opt-in interoperability against the disposable local xrdp CI fixture.
//! The fixture uses verified TLS-only mode, not NLA; never use its credentials elsewhere.
use std::time::Duration;
use std::sync::Arc;
use sshboss_proto::rdp_connector::{
    desktop_config, negotiate_with_channels, NegotiateFailure, RdpChannelOptions, RdpConnection,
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
    negotiate_with_channels(stream, config, &RdpChannelOptions::desktop_only(), None, ca, Duration::from_secs(60)).await
}

#[tokio::test]
async fn xrdp_verified_tls_frames_and_keyboard() {
    if std::env::var_os("SSHBOSS_LIVE_RDP").is_none() { return; }
    let path = std::path::PathBuf::from(std::env::var_os("SSHBOSS_RDP_CA").expect("xrdp fixture CA path"));
    let ca = std::fs::read(&path).expect("read disposable xrdp CA");
    assert!(connect("127.0.0.1", None, true).await.is_err(), "untrusted server must fail");
    assert!(connect("localhost", Some(&ca), true).await.is_err(), "wrong hostname must fail");
    assert!(connect("127.0.0.1", Some(&ca), false).await.is_err(), "NLA must not downgrade to TLS");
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
    assert!(negotiate_with_channels(ssh_stream, tls_config, &RdpChannelOptions::desktop_only(), None, Some(&ca), Duration::from_secs(30)).await.is_err(),
        "SSH must not replace the RDP certificate identity");
    let ssh_stream = rdp_transport::connect("127.0.0.1", 3389, RdpRoute::Ssh(jump.clone()), Duration::from_secs(10)).await.expect("open verified SSH channel to xrdp");
    let mut tls_config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    tls_config.enable_tls = true; tls_config.enable_credssp = false; tls_config.autologon = true;
    let connection = negotiate_with_channels(ssh_stream, tls_config, &RdpChannelOptions::desktop_only(), None, Some(&ca), Duration::from_secs(60)).await.expect("verified TLS over SSH to xrdp");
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
    jump.disconnect().await.expect("disconnect SSH jump");
}

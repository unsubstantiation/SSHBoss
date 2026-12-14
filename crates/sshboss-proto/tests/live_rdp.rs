//! Opt-in interoperability against the disposable local xrdp CI fixture.
//! The fixture uses verified TLS-only mode, not NLA; never use its credentials elsewhere.
use std::time::Duration;
use sshboss_proto::rdp_connector::{desktop_config, negotiate, RdpConnection};
use sshboss_proto::rdp_input::RdpInputTranslator;
use sshboss_proto::rdp_session::{RdpSession, RdpUpdate};
use sshboss_proto::rdp_transport::{self, RdpRoute};
use sshboss_proto::ProtoError;
use serde_json::json;

async fn connect(host: &str, ca: Option<&[u8]>, tls_only: bool) -> Result<RdpConnection, ProtoError> {
    let stream = rdp_transport::connect(host, 3389, RdpRoute::Direct, Duration::from_secs(10)).await?;
    let mut config = desktop_config("rdptest".into(), "fixture-password".into(), None, 800, 600);
    if tls_only { config.enable_tls = true; config.enable_credssp = false; config.autologon = true; }
    negotiate(stream, config, ca, Duration::from_secs(60)).await
}

#[tokio::test]
async fn xrdp_verified_tls_frames_and_keyboard() {
    let Some(path) = std::env::var_os("SSHBOSS_LIVE_RDP_CA") else { return; };
    let ca = std::fs::read(path).expect("read disposable xrdp CA");
    assert!(connect("127.0.0.1", None, true).await.is_err(), "untrusted server must fail");
    assert!(connect("localhost", Some(&ca), true).await.is_err(), "wrong hostname must fail");
    assert!(connect("127.0.0.1", Some(&ca), false).await.is_err(), "NLA must not downgrade to TLS");
    let connection = connect("127.0.0.1", Some(&ca), true).await.expect("verified TLS-only xrdp connection");
    let mut session = RdpSession::new(connection);
    let mut saw_frame = false;
    tokio::time::timeout(Duration::from_secs(90), async {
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
    }).await.expect("timed out waiting for xrdp desktop and focused fixture");
    let mut translator = RdpInputTranslator::default();
    for (code, key, down) in [("KeyA", "a", true), ("KeyA", "a", false), ("Enter", "Enter", true), ("Enter", "Enter", false)] {
        session.send_desktop_input(&mut translator, &json!({"type":"key", "code":code, "key":key,
            "down":down, "location":0, "repeat":false})).await.expect("send RDP keyboard input");
    }
    let received = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(result) = std::fs::read("/tmp/sshboss-live-rdp/result") { break result; }
            tokio::select! {
                packet = session.read_packet() => {
                    if matches!(session.process_packet(packet.expect("read xrdp after input")).await.expect("process xrdp after input"), RdpUpdate::Closed) {
                        panic!("xrdp closed before processing input");
                    }
                },
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
    }).await.expect("timed out waiting for input fixture");
    assert_eq!(received, b"a", "wrong keyboard input");
}

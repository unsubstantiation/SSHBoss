//! Per-hop key-file routing over real in-memory SSH test servers.
use sshboss_engine::url_and_raw::{connect_ssh_for_shell, parse_site_url};
use sshboss_test_support::{generate_ed25519_ssh_key, start_mock_ssh_server, UnlockedVault};
use std::sync::Arc;
use sshboss_types::TunnelConfig;

#[tokio::test]
async fn each_jump_uses_its_own_key_and_verified_host_key() {
    let tmp = tempfile::tempdir().unwrap();
    let first = generate_ed25519_ssh_key(0x61, "first-jump");
    let second = generate_ed25519_ssh_key(0x62, "last-jump");
    let dest = generate_ed25519_ssh_key(0x63, "destination");
    let (first_port, first_fp, _, _) = start_mock_ssh_server(0x71, first.private_key.public_key().clone(), true).await;
    let (second_port, second_fp, _, _) = start_mock_ssh_server(0x72, second.private_key.public_key().clone(), true).await;
    let (dest_port, dest_fp, _, _) = start_mock_ssh_server(0x73, dest.private_key.public_key().clone(), false).await;
    let first_path = tmp.path().join("first.key");
    let second_path = tmp.path().join("second.key");
    let dest_path = tmp.path().join("dest.key");
    std::fs::write(&first_path, first.openssh_pem).unwrap();
    std::fs::write(&second_path, second.openssh_pem).unwrap();
    std::fs::write(&dest_path, dest.openssh_pem).unwrap();

    let mut spec = parse_site_url(&format!("ssh://tester@127.0.0.1:{dest_port}")).unwrap();
    spec.session.hostkey = dest_fp;
    spec.session.keyfile = Some(dest_path.to_string_lossy().into_owned());
    spec.raw_fields.insert("auth_gssapi".into(), "0".into());
    spec.session.tunnel = Some(TunnelConfig {
        enabled: true, host: "127.0.0.1".into(), port: second_port,
        username: "tester".into(), hostkey: second_fp,
        keyfile: Some(second_path.to_string_lossy().into_owned()), ..Default::default()
    });
    let mut hops = serde_json::json!([{
        "host": "127.0.0.1", "port": first_port, "username": "tester",
        "hostkey": first_fp, "keyfile": first_path.to_string_lossy()
    }]);
    spec.raw_fields.insert("tunnel_prior_hops".into(), hops.to_string());
    let (connection, jump) = connect_ssh_for_shell(&spec, tmp.path(), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.unwrap();
    connection.disconnect().await.unwrap();
    jump.unwrap().close().await.unwrap();

    hops[0]["keyfile"] = serde_json::json!(second_path.to_string_lossy());
    spec.raw_fields.insert("tunnel_prior_hops".into(), hops.to_string());
    assert!(connect_ssh_for_shell(&spec, tmp.path(), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "the wrong preceding-hop key must not connect or fall back to another route");
}

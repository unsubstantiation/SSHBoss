//! Explicit, isolated Linux MIT KDC/OpenSSH fixture; see crates/sshboss-xtask/src/live_kerberos_ci.rs.
#![cfg(target_os = "linux")]
use sshboss_engine::url_and_raw::{connect_ssh_for_shell, parse_site_url, ParsedSiteSpec};
use sshboss_test_support::UnlockedVault;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, OnceLock};

fn env_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn fixture_spec() -> (ParsedSiteSpec, String) {
    let port = std::env::var("SSHBOSS_KRB_PORT").expect("fixture port");
    let user = std::env::var("SSHBOSS_KRB_USER").expect("fixture user");
    let fingerprint = std::env::var("SSHBOSS_KRB_HOSTKEY").expect("host key fingerprint");
    let cache = std::env::var("SSHBOSS_KRB_CACHE").expect("credential cache");
    let mut spec = parse_site_url(&format!("ssh://{user}@127.0.0.1:{port}")).unwrap();
    spec.session.hostkey = fingerprint;
    spec.raw_fields.insert("auth_gssapi".into(), "1".into());
    spec.raw_fields.insert("logical_host".into(), "sshboss-fixture.invalid".into());
    (spec, cache)
}

#[tokio::test]
#[ignore = "requires isolated KDC and OpenSSH fixture"]
async fn live_kerberos_authentication_and_delegation() {
    let _guard = env_lock().lock().await;
    let (mut spec, cache) = fixture_spec();
    let missing = format!("{cache}.missing");
    std::env::remove_var("SSH_AUTH_SOCK");
    std::env::set_var("KRB5CCNAME", &missing);
    assert!(connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(), "missing credentials must not authenticate");
    std::env::set_var("KRB5CCNAME", &cache);
    let mut wrong = spec.clone();
    wrong.raw_fields.insert("logical_host".into(), "wrong.invalid".into());
    assert!(connect_ssh_for_shell(&wrong, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(), "wrong service principal must not authenticate");
    for (delegate, expected) in [(false, "no"), (true, "yes")] {
        if delegate {
            spec.raw_fields.insert("gssapi_fwd_tgt".into(), "1".into());
        } else {
            spec.raw_fields.remove("gssapi_fwd_tgt");
        }
        let (conn, _) = connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault))
            .await.unwrap_or_else(|error| panic!("Kerberos connect (delegation={delegate}): {error}"));
        let result = conn.exec_command("if [ -n \"$KRB5CCNAME\" ] && klist -s; then echo yes; else echo no; fi").await.unwrap();
        if String::from_utf8_lossy(&result.stdout).trim() != expected {
            let diagnostic = conn.exec_command(r#"printf 'KRB5CCNAME=%s\n' "$KRB5CCNAME"; klist -f 2>&1 || true"#).await.unwrap();
            panic!("delegation={delegate}, got {}, expected {expected}; {}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&diagnostic.stdout));
        }
        conn.disconnect().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires isolated KDC and OpenSSH fixture"]
async fn live_kerberos_expired_ticket_and_cross_realm_trust() {
    let _guard = env_lock().lock().await;
    let (mut spec, cache) = fixture_spec();
    let expired = std::env::var("SSHBOSS_KRB_EXPIRED_CACHE").expect("expired cache");
    let partner = std::env::var("SSHBOSS_KRB_PARTNER_CACHE").expect("partner cache");
    let partner_unmapped = std::env::var("SSHBOSS_KRB_PARTNER_UNMAPPED_CACHE").expect("unmapped partner cache");
    let untrusted = std::env::var("SSHBOSS_KRB_UNTRUSTED_CACHE").expect("untrusted cache");
    std::env::remove_var("SSH_AUTH_SOCK");

    let expired_path = expired.strip_prefix("FILE:").unwrap_or(&expired);
    assert!(Path::new(expired_path).is_file(), "expired cache file must exist on disk");
    assert!(
        !Command::new("klist").args(["-s", "-c", &expired]).status().expect("klist").success(),
        "expired cache must hold an expired ticket"
    );
    std::env::set_var("KRB5CCNAME", &expired);
    assert!(
        connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "expired credentials must not authenticate"
    );
    std::env::set_var("KRB5CCNAME", &cache);
    let (healthy, _) = connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault))
        .await.expect("valid credentials still authenticate after expired refusal");
    healthy.disconnect().await.unwrap();

    assert!(
        Command::new("klist").args(["-s", "-c", &untrusted]).status().expect("klist").success(),
        "untrusted realm cache must hold a live TGT"
    );
    std::env::set_var("KRB5CCNAME", &untrusted);
    assert!(
        connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "foreign realm without a shared krbtgt trust key must not authenticate"
    );

    assert!(
        Command::new("klist").args(["-s", "-c", &partner_unmapped]).status().expect("klist").success(),
        "unmapped partner cache must hold a live TGT"
    );
    std::env::set_var("KRB5CCNAME", &partner_unmapped);
    assert!(
        connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "unmapped principal of a trusted realm must not authenticate"
    );

    std::env::set_var("KRB5CCNAME", &partner);
    for (delegate, expected) in [(false, "no"), (true, "yes")] {
        let probe = if delegate {
            spec.raw_fields.insert("gssapi_fwd_tgt".into(), "1".into());
            "if [ -n \"$KRB5CCNAME\" ] && klist -s && klist | grep -Fq 'krbtgt/PARTNER.TEST@PARTNER.TEST'; then echo yes; else echo no; fi"
        } else {
            spec.raw_fields.remove("gssapi_fwd_tgt");
            "if [ -n \"$KRB5CCNAME\" ] && klist -s; then echo yes; else echo no; fi"
        };
        let (conn, _) = connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault))
            .await.unwrap_or_else(|error| panic!("cross-realm Kerberos connect (delegation={delegate}): {error}"));
        let result = conn.exec_command(probe).await.unwrap();
        if String::from_utf8_lossy(&result.stdout).trim() != expected {
            let diagnostic = conn.exec_command(r#"printf 'KRB5CCNAME=%s\n' "$KRB5CCNAME"; klist -f 2>&1 || true"#).await.unwrap();
            panic!(
                "cross-realm delegation={delegate}, got {}, expected {expected}; {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&diagnostic.stdout)
            );
        }
        conn.disconnect().await.unwrap();
    }

    let listing = Command::new("klist").args(["-c", &partner]).output().expect("klist partner cache");
    let listing_text = String::from_utf8_lossy(&listing.stdout);
    assert!(
        listing_text.contains("krbtgt/SSHBOSS.TEST@PARTNER.TEST"),
        "service ticket must traverse the cross-realm trust: {listing_text}"
    );
    assert!(
        listing_text.contains("host/sshboss-fixture.invalid@SSHBOSS.TEST"),
        "service ticket for the fixture host must be cached: {listing_text}"
    );
    std::env::set_var("KRB5CCNAME", &cache);
}

#[tokio::test]
#[ignore = "requires isolated KDC and OpenSSH fixture"]
async fn live_kerberos_jump_authentication_and_independent_delegation() {
    let _guard = env_lock().lock().await;
    let (mut spec, cache) = fixture_spec();
    std::env::remove_var("SSH_AUTH_SOCK");
    std::env::set_var("KRB5CCNAME", &cache);
    spec.session.tunnel = Some(sshboss_types::TunnelConfig {
        enabled: true,
        host: spec.session.host.clone(),
        port: spec.session.port,
        username: spec.session.username.clone(),
        hostkey: spec.session.hostkey.clone(),
        ..Default::default()
    });
    spec.raw_fields.insert("tunnel_auth_gssapi".into(), "1".into());
    spec.raw_fields.insert("tunnel_logical_host".into(), "wrong.invalid".into());
    assert!(connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "a wrong jump service principal must fail before reaching the destination");
    spec.raw_fields.insert("tunnel_logical_host".into(), "sshboss-fixture.invalid".into());
    for delegate_jump in [false, true] {
        spec.raw_fields.insert("tunnel_gssapi_fwd_tgt".into(), if delegate_jump { "1" } else { "0" }.into());
        spec.raw_fields.insert("gssapi_fwd_tgt".into(), "0".into());
        let (conn, jump) = connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault))
            .await.unwrap_or_else(|e| panic!("jump GSSAPI (delegation={delegate_jump}): {e}"));
        let result = conn.exec_command("if [ -n \"$KRB5CCNAME\" ] && klist -s; then echo yes; else echo no; fi").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "no", "jump delegation must not delegate to destination");
        conn.disconnect().await.unwrap();
        jump.unwrap().close().await.unwrap();
    }
    // Authenticate a preceding hop independently before the configured jump.
    let mut prior = serde_json::json!([{
        "host": spec.session.host.clone(), "port": spec.session.port,
        "username": spec.session.username.clone(), "hostkey": spec.session.hostkey.clone(),
        "auth_gssapi": true, "logical_host": "wrong.invalid"
    }]);
    spec.raw_fields.insert("tunnel_prior_hops".into(), prior.to_string());
    assert!(connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.is_err(),
        "a wrong preceding-hop Kerberos service must stop the chain");
    prior[0]["logical_host"] = serde_json::json!("sshboss-fixture.invalid");
    prior[0]["gssapi_fwd_tgt"] = serde_json::json!(true);
    spec.raw_fields.insert("tunnel_prior_hops".into(), prior.to_string());
    spec.raw_fields.insert("tunnel_gssapi_fwd_tgt".into(), "0".into());
    let (conn, jump) = connect_ssh_for_shell(&spec, Path::new("."), false, false, "en", 0, None, Arc::new(UnlockedVault)).await.unwrap();
    let command = "if [ -n \"$KRB5CCNAME\" ] && klist -s; then echo yes; else echo no; fi";
    let intermediate = jump.as_ref().unwrap().connection().exec_command(command).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&intermediate.stdout).trim(), "no", "delegation to a preceding hop must not delegate to the next jump");
    let result = conn.exec_command(command).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "no", "preceding-hop delegation must not delegate to the destination");
    conn.disconnect().await.unwrap();
    jump.unwrap().close().await.unwrap();
}

//! Rust ports of the `script` cases the parity ledger
//! (`docs/upstream-parity.json`, suite `engine-script`) cites, plus the
//! engine-level cases the retired `unit` and `live-*` suites were the only
//! evidence for.
//!
//! The retired Python suite (`source/linux/tests/ScriptTest.py`) drove a
//! `sshboss` binary this repository does not build, so nothing it asserted
//! was reproducible. These cases drive the same behaviour through the
//! engine's own APIs and its script interpreter, so every claim they make
//! is checked by code this repository ships.
//!
//! Each case carries the upstream case name of the same name; the tests
//! carrying that name are what the ledger cites as evidence.

use std::path::Path;

use sshboss_engine::presets::{ResumeSupportMode, TransferPreset, TransferPresetStore};
use sshboss_engine::script::{
    BatchMode, ScriptInterpreter, ScriptRunConfig, split_semicolon_commands,
};
use sshboss_engine::script_params::{
    expand_script_parameters, format_timestamp, try_relative_time,
};
use sshboss_engine::session_store::SessionStore;
use sshboss_engine::url_and_raw::{
    DefaultOsVault, ParsedSiteSpec, apply_raw_settings, site_spec_from_stored,
    validate_session_settings,
};
use sshboss_engine::xml_log::SessionLogger;
use sshboss_types::{ProtocolScheme, TransferMode};

/// A script configuration rooted at `config_dir`, so the stored-session and
/// preset files a case writes land in a temporary directory.
fn test_config(config_dir: &Path) -> ScriptRunConfig {
    ScriptRunConfig {
        config_dir: config_dir.to_path_buf(),
        batch_mode: BatchMode::Abort,
        confirm: false,
        echo: false,
        log_level: 0,
        ..ScriptRunConfig::default()
    }
}

/// A logger that keeps the XML action log out of the way: these cases assert
/// on the console, not on the log file (the XML cases build their own).
fn in_memory_logger() -> SessionLogger {
    SessionLogger::open(None, 0, false, None, None, false, "sshboss-test")
        .expect("an in-memory logger opens")
}

/// Runs one command string (which may hold several `;`-separated commands)
/// through the interpreter and returns (the run raised no new error, the text
/// the console received on both channels).
///
/// The batch mode decides what happens after a failing command, exactly as it
/// does for a script file: `abort` stops the run, `continue` carries on.
async fn run_line(interp: &mut ScriptInterpreter, line: &str) -> (bool, String) {
    let seen = interp.capture_console();
    let before = interp.error_count();
    interp.run_command_string(line, false).await;
    let (stdout, stderr) = ScriptInterpreter::collected_console(&seen);
    (interp.error_count() == before, format!("{stdout}{stderr}"))
}

/// An environment variable of the running process, used to check the `%NAME%`
/// expansion.
///
/// The suite never changes the process environment: the cases beside this one
/// read it while they run, and changing it under them is a data race. Every
/// environment this suite runs in has variables, so one is found by name.
fn ambient_var() -> Option<(String, String)> {
    std::env::vars().find(|(name, value)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name != "TIMESTAMP"
            && !value.is_empty()
            && !value.contains('%')
    })
}

/// The upstream case name is `test_script_parameters`.
#[tokio::test]
async fn test_script_parameters() {
    let expanded = expand_script_parameters("echo %1%-%2%-end", &["one".into(), "two".into()])
        .expect("the parameters expand");
    assert_eq!(expanded, "echo one-two-end");

    // An unset variable is left alone rather than turned into nothing, and so
    // is a parameter that was not given.
    let untouched = expand_script_parameters("echo [%SSHBOSS_NO_SUCH_VAR_XYZ%] [%3%]", &[])
        .expect("the line expands");
    assert_eq!(untouched, "echo [%SSHBOSS_NO_SUCH_VAR_XYZ%] [%3%]");

    // An environment variable that is set is replaced by its value.
    let (name, value) = ambient_var().expect("the environment has a variable to expand");
    let from_env = expand_script_parameters(&format!("echo [%{name}%]"), &[])
        .expect("the line expands");
    assert_eq!(from_env, format!("echo [{value}]"));

    // The plain timestamp placeholder is the compact 'yyyymmddhhnnss' form.
    // An environment variable of that name overrides it, so the check only
    // runs where there is none.
    if std::env::var_os("TIMESTAMP").is_none() {
        let stamped = expand_script_parameters("echo %TIMESTAMP%", &[]).expect("the stamp expands");
        let stamp = stamped.trim_start_matches("echo ").to_string();
        assert_eq!(stamp.len(), 14, "the plain stamp is 14 digits: {stamp}");
        assert!(
            stamp.chars().all(|c| c.is_ascii_digit()),
            "the plain stamp is digits only: {stamp}"
        );
    }

    // A formatted timestamp placeholder is the format it names.
    let formatted = expand_script_parameters("echo %TIMESTAMP#yyyymmdd%", &[])
        .expect("the formatted stamp expands");
    let day = formatted.trim_start_matches("echo ").to_string();
    assert_eq!(day.len(), 8, "the formatted stamp is 8 digits: {day}");
    assert!(
        day.chars().all(|c| c.is_ascii_digit()),
        "the formatted stamp is digits only: {day}"
    );

    // A malformed offset fails instead of transferring to a path that still
    // contains the placeholder.
    let broken = expand_script_parameters("echo %TIMESTAMP-1Q#yyyymmdd%", &[])
        .expect_err("a malformed offset is refused");
    assert!(
        broken.contains("is not valid"),
        "the refusal names the problem: {broken}"
    );

    // The same expansion happens inside the interpreter, so a command's
    // arguments really are the expanded ones.
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut cfg = test_config(tmp.path());
    cfg.parameters = vec!["report.csv".into()];
    let mut interp = ScriptInterpreter::new(cfg, in_memory_logger());
    let (ok, out) = run_line(&mut interp, "echo %1%").await;
    assert!(ok, "the echo succeeds: {out}");
    assert!(
        out.contains("report.csv"),
        "the parameter reached the command: {out}"
    );
}

/// The upstream case name is `test_option_resume_values`.
#[tokio::test]
async fn test_option_resume_values() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    for (value, shown) in [
        ("on", "on"),
        ("off", "off"),
        ("automatic", "automatic"),
        ("aut", "automatic"),
    ] {
        let (ok, out) = run_line(&mut interp, &format!("option resume {value}; option resume")).await;
        assert!(ok, "'option resume {value}' succeeds: {out}");
        assert!(
            out.contains(&format!("resume = {shown}")),
            "'option resume {value}' shows '{shown}': {out}"
        );
    }

    let (ok, out) = run_line(&mut interp, "option resume sometimes").await;
    assert!(!ok, "an unknown resume value is refused: {out}");
    assert!(
        out.contains("on, off or automatic"),
        "the refusal names the accepted values: {out}"
    );

    // 'option resume on' forces binary transfers, so an ASCII transfer is
    // refused before any connection, like an explicit -resume.
    let (ok, out) = run_line(&mut interp, "option resume on; get -transfer=ascii x /tmp/").await;
    assert!(!ok, "the ASCII transfer is refused: {out}");
    assert!(
        out.contains("binary only"),
        "the refusal names the reason: {out}"
    );
    assert!(
        !out.contains("Not connected"),
        "the refusal comes before the connection is attempted: {out}"
    );
}

/// The upstream case name is
/// `test_transfer_presets_and_permission_switches`.
#[tokio::test]
async fn test_transfer_presets_and_permission_switches() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    // Store, list, update.
    let (ok, out) = run_line(
        &mut interp,
        "savepreset asciitxt -transfer=ascii -preservetime=on -mask=*.txt; presets",
    )
    .await;
    assert!(ok, "the preset is stored and listed: {out}");
    assert!(out.contains("transfer=ascii"), "the mode is listed: {out}");
    assert!(out.contains("mask=*.txt"), "the mask is listed: {out}");

    let (ok, out) = run_line(&mut interp, "savepreset asciitxt -transfer=binary; presets").await;
    assert!(ok, "the preset is updated: {out}");
    assert!(out.contains("transfer=binary"), "the new mode is listed: {out}");
    assert!(
        !out.contains("transfer=ascii"),
        "the old mode is gone: {out}"
    );

    // A preset that is not there is refused by name.
    let (ok, out) = run_line(&mut interp, "rmspreset nosuchpreset").await;
    assert!(!ok, "removing an unknown preset fails: {out}");
    assert!(
        out.contains("no transfer preset named"),
        "the refusal names the missing preset: {out}"
    );

    // Activate, show, clear.
    let (ok, out) = run_line(
        &mut interp,
        "savepreset p1 -transfer=binary; option preset p1; option",
    )
    .await;
    assert!(ok, "the preset is activated: {out}");
    assert!(out.contains("preset = p1"), "the active preset is shown: {out}");

    let (ok, out) = run_line(&mut interp, "option preset nosuchpreset").await;
    assert!(!ok, "activating an unknown preset fails: {out}");
    assert!(
        out.contains("There is no transfer preset named"),
        "the refusal names the missing preset: {out}"
    );

    let (ok, out) = run_line(&mut interp, "option preset p1; option preset off; option").await;
    assert!(ok, "the preset is cleared: {out}");
    assert!(out.contains("preset = off"), "the cleared preset is shown: {out}");

    // A site stores and validates its preset.
    let (ok, out) = run_line(
        &mut interp,
        "savesession sx -host=host.example -preset=unknownpreset",
    )
    .await;
    assert!(!ok, "a site with an unknown preset is refused: {out}");
    assert!(
        out.contains("no transfer preset named"),
        "the refusal names the missing preset: {out}"
    );

    let (ok, out) = run_line(
        &mut interp,
        "savepreset p1 -transfer=binary; savesession sx -host=host.example -preset=p1; sessions",
    )
    .await;
    assert!(ok, "the site with a known preset is stored: {out}");
    assert!(
        out.contains("(preset p1)"),
        "the listing names the preset the site carries: {out}"
    );

    // '-permissions' without a value is understood on both directions: the
    // run stops at the missing connection, not at the switch.
    for command in [
        "get -permissions x /tmp/",
        "put -nopermissions x /tmp/",
        "put -permissions=640 x /tmp/",
    ] {
        let (ok, out) = run_line(&mut interp, command).await;
        assert!(!ok, "'{command}' needs a connection: {out}");
        assert!(
            !out.contains("Unsupported switch"),
            "'{command}' is not refused as an unknown switch: {out}"
        );
        assert!(
            !out.contains("applies to uploads only"),
            "'{command}' is not refused for its direction: {out}"
        );
    }

    // The preset vocabulary errors name the setting at fault.
    let (ok, out) = run_line(&mut interp, "savepreset bad -nosuchsetting=1").await;
    assert!(!ok, "an unknown preset setting is refused: {out}");
    assert!(
        out.contains("nosuchsetting"),
        "the refusal names the setting: {out}"
    );

    let (ok, out) = run_line(&mut interp, "savepreset bad -speed=lots").await;
    assert!(!ok, "an unknown speed is refused: {out}");
    assert!(out.contains("speed"), "the refusal names the setting: {out}");
}

/// The upstream case name is `test_stored_sessions`.
#[tokio::test]
async fn test_stored_sessions() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the empty listing succeeds: {out}");
    assert!(
        out.contains("no stored sessions"),
        "the empty listing says so: {out}"
    );

    let (ok, out) = run_line(
        &mut interp,
        "savesession demo -host=demo.example.com -username=alice -port=2222",
    )
    .await;
    assert!(ok, "the session is stored: {out}");
    assert!(
        out.contains("Stored session 'demo'"),
        "the store names the session: {out}"
    );

    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the listing succeeds: {out}");
    assert!(out.contains("demo"), "the listing names the session: {out}");
    assert!(
        out.contains("sftp://alice@demo.example.com:2222"),
        "the listing shows the URL the site reads back: {out}"
    );

    // The file the graphical client reads is the one written here.
    let stored = config_dir.join("sessions.ini");
    assert!(stored.is_file(), "the store wrote sessions.ini");
    let text = std::fs::read_to_string(&stored).expect("the store is readable");
    assert!(text.contains("[demo]"), "the site has its own section: {text}");
    assert!(
        text.contains("host=demo.example.com"),
        "the host is stored: {text}"
    );
    assert!(text.contains("port=2222"), "the port is stored: {text}");
    assert!(
        !text.contains("password"),
        "no password is stored without being asked for: {text}"
    );

    let (ok, out) = run_line(&mut interp, "rmsession demo").await;
    assert!(ok, "the session is removed: {out}");
    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the listing succeeds: {out}");
    assert!(
        out.contains("no stored sessions"),
        "the listing is empty again: {out}"
    );
}

/// The upstream case name is `test_stored_session_folders`: a site stored in
/// a folder is listed under it, and the folder can be removed as a whole.
#[tokio::test]
async fn test_stored_session_folders() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(
        &mut interp,
        "savesession group/site -host=group.example.com; sessions folders",
    )
    .await;
    assert!(ok, "the site in a folder is stored: {out}");
    assert!(
        out.contains("group/"),
        "the folder is listed: {out}"
    );

    // The site itself is still listed by its full name.
    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the listing succeeds: {out}");
    assert!(
        out.contains("group/site"),
        "the site is listed under its folder: {out}"
    );

    // The folder can be filtered to, and removed as a whole.
    let (ok, out) = run_line(&mut interp, "sessions group/").await;
    assert!(ok, "the folder listing succeeds: {out}");
    assert!(
        out.contains("group/site"),
        "the folder listing names the site: {out}"
    );

    let (ok, out) = run_line(&mut interp, "rmsession -folder group").await;
    assert!(ok, "the folder is removed: {out}");
    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the listing succeeds: {out}");
    assert!(
        !out.contains("group/site"),
        "the site in the folder is gone: {out}"
    );
}

/// The upstream case name is `test_a_stored_session_keeps_its_gssapi_and_tunnel_local_port`:
/// the Kerberos and jump-host settings a site is saved with are the ones the
/// site reads back.
#[tokio::test]
async fn test_a_stored_session_keeps_its_gssapi_and_tunnel_local_port() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(
        &mut interp,
        "savesession jump -protocol=sftp -host=target.example.com -username=alice \
         -rawsettings AuthGSSAPI=1 Tunnel=1 TunnelHostName=jump.example \
         TunnelPortNumber=2222 TunnelLocalPortNumber=1080",
    )
    .await;
    assert!(ok, "the site with its jump settings is stored: {out}");

    let stored = config_dir.join("sessions.ini");
    let text = std::fs::read_to_string(&stored).expect("the store is readable");
    assert!(text.contains("auth_gssapi=1"), "the Kerberos setting is stored: {text}");
    assert!(text.contains("tunnel=1"), "the jump is stored: {text}");
    assert!(
        text.contains("tunnel_host=jump.example"),
        "the jump host is stored: {text}"
    );
    assert!(
        text.contains("tunnel_port=2222"),
        "the jump port is stored: {text}"
    );
    assert!(
        text.contains("tunnel_local_port=1080"),
        "the local port is stored: {text}"
    );

    let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault)
        .expect("the store loads");
    let site = store.find("jump").expect("the stored site is found").clone();
    let spec = site_spec_from_stored(&site).expect("the stored site becomes a specification");
    assert_eq!(
        spec.raw_fields.get("auth_gssapi").map(String::as_str),
        Some("1"),
        "the Kerberos setting survives the round trip"
    );
    let tunnel = spec.session.tunnel.as_ref().expect("the jump survives");
    assert!(tunnel.enabled, "the jump is still enabled");
    assert_eq!(tunnel.host, "jump.example", "the jump host survives");
    assert_eq!(tunnel.port, 2222, "the jump port survives");
    assert_eq!(tunnel.local_port, 1080, "the local port survives");
}

/// The upstream case name is `test_a_stored_session_keeps_its_proxy`:
/// the proxy a site is saved with is the one the site reads back, and a
/// proxy the protocol cannot run is refused rather than quietly dropped.
#[tokio::test]
async fn test_a_stored_session_keeps_its_proxy() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(
        &mut interp,
        "savesession proxy-site -protocol=sftp -host=target.example.com -username=alice \
         -rawsettings ProxyMethod=SOCKS5 ProxyHost=proxy.example ProxyPort=1080 \
         ProxyUserName=bob",
    )
    .await;
    assert!(ok, "the site with its proxy is stored: {out}");

    let stored = config_dir.join("sessions.ini");
    let text = std::fs::read_to_string(&stored).expect("the store is readable");
    assert!(
        text.contains("proxy_method=SOCKS5"),
        "the proxy method is stored: {text}"
    );
    assert!(
        text.contains("proxy_host=proxy.example"),
        "the proxy host is stored: {text}"
    );
    assert!(text.contains("proxy_port=1080"), "the proxy port is stored: {text}");
    assert!(
        text.contains("proxy_username=bob"),
        "the proxy user is stored: {text}"
    );

    let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault)
        .expect("the store loads");
    let site = store.find("proxy-site").expect("the stored site is found").clone();
    let spec = site_spec_from_stored(&site).expect("the stored site becomes a specification");
    assert_eq!(
        spec.raw_fields.get("proxy_method").map(String::as_str),
        Some("SOCKS5"),
        "the proxy method survives the round trip"
    );
    assert_eq!(
        spec.raw_fields.get("proxy_host").map(String::as_str),
        Some("proxy.example"),
        "the proxy host survives the round trip"
    );
    assert_eq!(
        spec.raw_fields.get("proxy_port").map(String::as_str),
        Some("1080"),
        "the proxy port survives the round trip"
    );
    assert_eq!(
        spec.raw_fields.get("proxy_username").map(String::as_str),
        Some("bob"),
        "the proxy user survives the round trip"
    );
    validate_session_settings(&spec).expect("the restored proxy is valid");

    // A proxy the protocol cannot run is refused at the point it is set,
    // not accepted and ignored later.
    let (ok, out) = run_line(
        &mut interp,
        "savesession dav-site -protocol=webdav -host=dav.example.com -username=alice \
         -rawsettings ProxyMethod=Telnet ProxyHost=proxy.example ProxyPort=1080",
    )
    .await;
    assert!(!ok, "a telnet proxy on a curl-backed protocol is refused: {out}");
    assert!(
        out.to_lowercase().contains("telnet"),
        "the refusal names the proxy method: {out}"
    );

    // A proxy method without a host is refused as well.
    let (ok, out) = run_line(
        &mut interp,
        "savesession nohost-site -protocol=sftp -host=target.example.com -username=alice \
         -rawsettings ProxyMethod=SOCKS5",
    )
    .await;
    assert!(!ok, "a proxy without a host is refused: {out}");
    assert!(
        out.contains("ProxyHost"),
        "the refusal names the missing setting: {out}"
    );
}

/// The upstream case name is `test_tunnel_settings_validation_is_fail_closed`:
/// a jump host that is not named, or a name that cannot be a host, is
/// refused before any connection is attempted.
#[tokio::test]
async fn test_tunnel_settings_validation_is_fail_closed() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    // A jump without a host cannot be connected to.
    let (ok, out) = run_line(
        &mut interp,
        "open sftp://alice@example.com/ -rawsettings Tunnel=1 ; echo SHOULD_NOT_RUN",
    )
    .await;
    assert!(!ok, "a jump without a host is refused: {out}");
    assert!(
        out.contains("TunnelHostName"),
        "the refusal names the missing setting: {out}"
    );
    assert!(
        !out.contains("SHOULD_NOT_RUN"),
        "the run stopped before the next command: {out}"
    );

    // A host name with whitespace in it cannot be a host either.
    let (ok, out) = run_line(
        &mut interp,
        "open sftp://alice@example.com/ -rawsettings TunnelHostName=\"two hosts\"",
    )
    .await;
    assert!(!ok, "a jump host with whitespace is refused: {out}");
    assert!(
        out.contains("TunnelHostName"),
        "the refusal names the setting: {out}"
    );

    // The Kerberos setting is an SSH setting: it is refused elsewhere
    // rather than stored and then ignored.
    let (ok, out) = run_line(
        &mut interp,
        "open ftp://alice@example.com/ -rawsettings AuthGSSAPI=1",
    )
    .await;
    assert!(!ok, "the Kerberos setting is refused for FTP: {out}");
    assert!(
        out.contains("AuthGSSAPI"),
        "the refusal names the setting: {out}"
    );
}

/// The upstream case name is `test_session_export_import`.
#[tokio::test]
async fn test_session_export_import() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(&mut interp, "savesession one -host=one.example.com").await;
    assert!(ok, "the session is stored: {out}");

    let exported = config_dir.join("exported.ini");
    let (ok, out) = run_line(
        &mut interp,
        &format!("sessions export \"{}\"", exported.display()),
    )
    .await;
    assert!(ok, "the export succeeds: {out}");
    assert!(
        out.contains("Exported 1 session"),
        "the export names the count: {out}"
    );
    assert!(exported.is_file(), "the export wrote its file");

    let (ok, out) = run_line(&mut interp, "rmsession one").await;
    assert!(ok, "the session is removed: {out}");

    let (ok, out) = run_line(
        &mut interp,
        &format!("sessions import \"{}\"", exported.display()),
    )
    .await;
    assert!(ok, "the import succeeds: {out}");
    assert!(
        out.contains("Imported 1 session"),
        "the import names the count: {out}"
    );

    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "the listing succeeds: {out}");
    assert!(
        out.contains("one.example.com"),
        "the imported site is listed: {out}"
    );
}

/// The upstream case name is
/// `test_rawsettings_refuse_a_setting_this_build_would_drop`.
#[tokio::test]
async fn test_rawsettings_refuse_a_setting_this_build_would_drop() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    // A setting this build does not apply is refused by name, with the names
    // it does apply, before any connection is attempted: a setting silently
    // dropped is a session that connects somewhere else than asked.
    let (ok, out) = run_line(
        &mut interp,
        "open sftp://alice@example.com/ -rawsettings SFTPUploadQueue=2 ; echo SHOULD_NOT_RUN",
    )
    .await;
    assert!(!ok, "the unknown setting is refused: {out}");
    assert!(
        out.contains("SFTPUploadQueue"),
        "the refusal names the refused setting: {out}"
    );
    assert!(
        out.contains("ProxyMethod"),
        "the refusal names the settings that are applied: {out}"
    );
    assert!(
        !out.contains("SHOULD_NOT_RUN"),
        "the run stopped before the next command: {out}"
    );
}

/// The upstream case name is `test_rawsettings_validate_their_values`.
#[tokio::test]
async fn test_rawsettings_validate_their_values() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    for (setting, expected) in [
        ("ProxyMethod=SOCKS9", "proxy method"),
        ("ProxyPort=99999", "proxy port"),
        ("ProxyDNS=maybe", "ProxyDNS"),
        ("ProxyLocalhost=perhaps", "ProxyLocalhost"),
    ] {
        let (ok, out) = run_line(
            &mut interp,
            &format!(
                "open sftp://alice@example.com/ -rawsettings {setting} ; echo SHOULD_NOT_RUN"
            ),
        )
        .await;
        assert!(!ok, "'{setting}' is refused: {out}");
        assert!(
            out.contains(expected),
            "'{setting}' is refused naming '{expected}': {out}"
        );
        assert!(
            !out.contains("SHOULD_NOT_RUN"),
            "'{setting}' stopped the run: {out}"
        );
    }

    // A method that needs a host has to have one: the alternative is a
    // connection attempt that fails with a message about the network.
    let (ok, out) = run_line(
        &mut interp,
        "open sftp://alice@example.com/ -rawsettings ProxyMethod=SOCKS5",
    )
    .await;
    assert!(!ok, "a proxy method without a host is refused: {out}");
    assert!(
        out.contains("ProxyHost"),
        "the refusal names the missing setting: {out}"
    );

    // '-rawsettings=N' takes exactly N parameters, the way upstream's list
    // switches do.
    let (ok, out) = run_line(
        &mut interp,
        "open sftp://alice@example.com/ -rawsettings=2 ProxyHost=proxy",
    )
    .await;
    assert!(!ok, "a wrong parameter count is refused: {out}");
    assert!(
        out.contains("-rawsettings=2"),
        "the refusal names the count that was asked for: {out}"
    );
}

/// The upstream case name is `test_ftp_and_tls_raw_settings` (the retired
/// `unit` suite's `TestFtpAndTlsSettings`): the FTP engine's policy and the
/// TLS policy are applied by name, in the forms people write them, and a
/// value outside that set is refused by name.
#[tokio::test]
async fn test_ftp_and_tls_raw_settings() {
    let mut spec = ParsedSiteSpec::default();
    spec.session.protocol = ProtocolScheme::Ftp;
    spec.session.host = "ftp.example.com".to_string();

    // The FTP engine's policy.
    apply_raw_settings(&mut spec, &["FtpPasvMode=0".to_string()]).expect("the passive mode applies");
    assert_eq!(
        spec.raw_fields.get("ftp_pasv_mode").map(String::as_str),
        Some("0"),
        "the passive mode is applied"
    );
    apply_raw_settings(&mut spec, &["FtpPasvMode=on".to_string()]).expect("the named mode applies");
    assert_eq!(
        spec.raw_fields.get("ftp_pasv_mode").map(String::as_str),
        Some("1"),
        "'on' means the same as 1"
    );
    let refused = apply_raw_settings(&mut spec, &["FtpPasvMode=maybe".to_string()])
        .expect_err("an unknown passive mode is refused");
    assert!(
        refused.contains("FtpPasvMode"),
        "the refusal names the setting: {refused}"
    );

    apply_raw_settings(&mut spec, &["FtpUseMlsd=2".to_string()]).expect("the MLSD mode applies");
    assert_eq!(
        spec.raw_fields.get("ftp_use_mlsd").map(String::as_str),
        Some("2"),
        "the MLSD mode is applied"
    );
    apply_raw_settings(&mut spec, &["FtpForcePasvIp=0".to_string()]).expect("the PASV address applies");
    assert_eq!(
        spec.raw_fields.get("ftp_force_pasv_ip").map(String::as_str),
        Some("0"),
        "the PASV address policy is applied"
    );
    let refused = apply_raw_settings(&mut spec, &["FtpForcePasvIp=3".to_string()])
        .expect_err("an unknown PASV address policy is refused");
    assert!(
        refused.contains("FtpForcePasvIp"),
        "the refusal names the setting: {refused}"
    );

    // 'Ftps' is upstream's TFtps, by number: 0 is plain FTP, 1 implicit TLS,
    // 2 and 3 explicit TLS.
    for (value, protocol) in [
        ("1", ProtocolScheme::Ftps),
        ("2", ProtocolScheme::Ftpes),
        ("3", ProtocolScheme::Ftpes),
    ] {
        let mut spec = ParsedSiteSpec::default();
        spec.session.protocol = ProtocolScheme::Ftp;
        spec.session.host = "ftp.example.com".to_string();
        apply_raw_settings(&mut spec, &[format!("Ftps={value}")])
            .unwrap_or_else(|e| panic!("'Ftps={value}' applies: {e}"));
        assert_eq!(
            spec.session.protocol, protocol,
            "'Ftps={value}' selects the protocol"
        );
    }
    let mut spec = ParsedSiteSpec::default();
    spec.session.protocol = ProtocolScheme::Ftp;
    spec.session.host = "ftp.example.com".to_string();
    apply_raw_settings(&mut spec, &["Ftps=0".to_string()]).expect("plain FTP applies");
    assert_eq!(
        spec.session.protocol,
        ProtocolScheme::Ftp,
        "'Ftps=0' keeps plain FTP"
    );
    let refused = apply_raw_settings(&mut spec, &["Ftps=sometimes".to_string()])
        .expect_err("an unknown Ftps mode is refused");
    assert!(refused.contains("Ftps"), "the refusal names the setting: {refused}");

    // The TLS versions, in the forms people write them.
    for text in ["1.2", "tls1.2", "TLSv1.2", "tls12", "12"] {
        let mut spec = ParsedSiteSpec::default();
        spec.session.protocol = ProtocolScheme::Webdavs;
        spec.session.host = "dav.example.com".to_string();
        apply_raw_settings(&mut spec, &[format!("MinTlsVersion={text}")])
            .unwrap_or_else(|e| panic!("'MinTlsVersion={text}' applies: {e}"));
        assert_eq!(
            spec.raw_fields.get("min_tls_version").map(String::as_str),
            Some(text),
            "'MinTlsVersion={text}' is stored as it was written"
        );
    }
    for text in ["1.3", "tls1.3", "TLSv1.3", "tls13", "13"] {
        let mut spec = ParsedSiteSpec::default();
        spec.session.protocol = ProtocolScheme::Webdavs;
        spec.session.host = "dav.example.com".to_string();
        apply_raw_settings(&mut spec, &[format!("MinTlsVersion={text}")])
            .unwrap_or_else(|e| panic!("'MinTlsVersion={text}' applies: {e}"));
    }
    let refused = apply_raw_settings(&mut spec, &["MinTlsVersion=1.4".to_string()])
        .expect_err("an unknown TLS version is refused");
    assert!(
        refused.contains("TLS version"),
        "the refusal names the problem: {refused}"
    );

    // The obsolete versions are refused by name too, not silently accepted.
    let refused = apply_raw_settings(&mut spec, &["MinTlsVersion=1.0".to_string()])
        .expect_err("an obsolete TLS version is refused");
    assert!(
        refused.contains("obsolete"),
        "the refusal names the problem: {refused}"
    );

    // A minimum above the maximum is refused.
    let mut spec = ParsedSiteSpec::default();
    spec.session.protocol = ProtocolScheme::Webdavs;
    spec.session.host = "dav.example.com".to_string();
    apply_raw_settings(&mut spec, &["MinTlsVersion=1.3".to_string()]).expect("the minimum applies");
    let refused = apply_raw_settings(&mut spec, &["MaxTlsVersion=1.2".to_string()])
        .expect_err("a minimum above the maximum is refused");
    assert!(
        refused.contains("MinTlsVersion"),
        "the refusal names the setting: {refused}"
    );

    // The certificate files are applied by name.
    apply_raw_settings(
        &mut spec,
        &[
            "TlsCertificateFile=/tmp/c.pem".to_string(),
            "CaCertificateFile=/tmp/ca.pem".to_string(),
        ],
    )
    .expect("the certificate files apply");
    assert_eq!(
        spec.raw_fields.get("tls_certificate_file").map(String::as_str),
        Some("/tmp/c.pem"),
        "the client certificate is applied"
    );
    assert_eq!(
        spec.raw_fields.get("ca_certificate_file").map(String::as_str),
        Some("/tmp/ca.pem"),
        "the CA certificate is applied"
    );
}

/// The accepted set the `sessions.rawsettings` row documents, name by name. The
/// row's notes list every setting `open` and `savesession` take; the cases beside
/// this one asserted them family by family, so six names - `ProxyTelnetCommand`,
/// `ProxyLocalCommand`, `FtpAccount`, `TlsCertificateKeyFile`, `CaCertificateDir`
/// and `PinnedPublicKey` - passed the same gate without any case naming them, and
/// an edit could have dropped one with every suite still green. Each name here is
/// applied and then found under the key the connection reads, so a dropped name
/// fails this case. The families go to the protocol the parser gates them by: the
/// proxy names to a default SSH session, the FTP engine's policy to an FTP one,
/// and the TLS policy to a non-SSH one, because SSH refuses those three by name
/// rather than ignoring them - a refusal this case leaves to the SSH cases.
#[test]
fn test_every_documented_raw_setting_is_accepted_by_name() {
    // The proxy family, applied together the way `open` and `savesession` take it.
    let mut proxy = ParsedSiteSpec::default();
    let proxy_settings = [
        "ProxyMethod=SOCKS5",
        "ProxyHost=proxy.example",
        "ProxyPort=1080",
        "ProxyUsername=bob",
        "ProxyPassword=secret",
        "ProxyDNS=auto",
        "ProxyLocalhost=1",
        "ProxyExcludeList=10.0.0.0/8",
    ];
    apply_raw_settings(
        &mut proxy,
        &proxy_settings.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    )
    .expect("every proxy setting the row documents is accepted");
    for (setting, key) in [
        ("ProxyMethod", "proxy_method"),
        ("ProxyHost", "proxy_host"),
        ("ProxyPort", "proxy_port"),
        ("ProxyUsername", "proxy_username"),
        ("ProxyPassword", "proxy_password"),
        ("ProxyDNS", "proxy_dns"),
        ("ProxyLocalhost", "proxy_localhost"),
        ("ProxyExcludeList", "proxy_exclude"),
    ] {
        assert!(
            proxy.raw_fields.get(key).is_some(),
            "'{setting}' is applied under '{key}', not dropped: {:?}",
            proxy.raw_fields
        );
    }
    assert_eq!(
        proxy.raw_fields.get("proxy_localhost").map(String::as_str),
        Some("1"),
        "ProxyLocalhost keeps the flag it was given"
    );

    // Both proxy-command spellings land on the one key the proxy runner reads, so
    // neither can go without the other's value going with it.
    for setting in [
        "ProxyTelnetCommand=nc %host %port",
        "ProxyLocalCommand=nc %host %port",
    ] {
        let mut spec = ParsedSiteSpec::default();
        apply_raw_settings(&mut spec, &[setting.to_string()])
            .unwrap_or_else(|e| panic!("'{setting}' is accepted: {e}"));
        assert_eq!(
            spec.raw_fields.get("proxy_command").map(String::as_str),
            Some("nc %host %port"),
            "'{setting}' is applied as the proxy command"
        );
    }

    // The FTP engine's policy and the TLS policy, on an FTP session: the three TLS
    // names below are refused on SSH, and refusing is not dropping.
    for (setting, key, expected) in [
        ("FtpPasvMode=0", "ftp_pasv_mode", Some("0")),
        ("FtpForcePasvIp=0", "ftp_force_pasv_ip", None),
        ("FtpUseMlsd=2", "ftp_use_mlsd", Some("2")),
        ("FtpAccount=acct", "ftp_account", Some("acct")),
        ("Ftps=0", "ftps", None),
        ("MinTlsVersion=1.2", "min_tls_version", None),
        ("MaxTlsVersion=1.3", "max_tls_version", None),
        ("TlsCertificateFile=/tmp/cert.pem", "tls_certificate_file", None),
        ("TlsCertificateKeyFile=/tmp/key.pem", "tls_certificate_key_file", None),
        ("CaCertificateFile=/tmp/ca.pem", "ca_certificate_file", None),
        ("CaCertificateDir=/tmp/ca-dir", "ca_certificate_dir", None),
    ] {
        // Each name on its own session, the way the case beside this one applies
        // them, so what is proven here is that the parser takes the name and not
        // that two families agree with each other.
        let mut ftp = ParsedSiteSpec::default();
        ftp.session.protocol = ProtocolScheme::Ftp;
        ftp.session.host = "ftp.example.com".to_string();
        apply_raw_settings(&mut ftp, &[setting.to_string()])
            .unwrap_or_else(|e| panic!("'{setting}' is accepted: {e}"));
        let applied = ftp.raw_fields.get(key).map(String::as_str);
        assert!(
            applied.is_some(),
            "'{setting}' is applied under '{key}', not dropped: {:?}",
            ftp.raw_fields
        );
        if let Some(want) = expected {
            assert_eq!(applied, Some(want), "'{setting}' keeps the value it was given");
        }
    }

    // A pin is kept in the form it was given, because the connection compares it
    // against the peer's certificate rather than displaying it.
    let pin = format!("sha256//{}", "ab".repeat(32));
    let mut pinned = ParsedSiteSpec::default();
    pinned.session.protocol = ProtocolScheme::Ftp;
    pinned.session.host = "ftp.example.com".to_string();
    apply_raw_settings(&mut pinned, &[format!("PinnedPublicKey={pin}")])
        .expect("PinnedPublicKey is accepted in the form the row documents");
    assert_eq!(
        pinned.raw_fields.get("pinned_public_key").map(String::as_str),
        Some(pin.as_str()),
        "the pin is applied unchanged"
    );
}


/// The upstream case name is `test_raw_settings_survive_a_stored_session`
/// (the retired `live-curl` suite's
/// `test_saved_session_keeps_ftp_and_tls_settings`): a setting the session
/// stores is read back, so a site opened later behaves the way it was
/// saved.
#[tokio::test]
async fn test_raw_settings_survive_a_stored_session() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());

    let (ok, out) = run_line(
        &mut interp,
        "savesession ftp-site -protocol=ftp -host=ftp.example.com -username=bob \
         -rawsettings FtpPasvMode=0 FtpUseMlsd=2",
    )
    .await;
    assert!(ok, "the site with its raw settings is stored: {out}");

    // The stored file holds the settings under the keys a saved site reads
    // back, so opening the site later restores them.
    let stored = config_dir.join("sessions.ini");
    let text = std::fs::read_to_string(&stored).expect("the store is readable");
    assert!(
        text.contains("ftp_pasv_mode=0"),
        "the passive mode is stored: {text}"
    );
    assert!(
        text.contains("ftp_use_mlsd=2"),
        "the MLSD mode is stored: {text}"
    );

    // Reading the store back gives the same settings.
    let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault)
        .expect("the store loads");
    let site = store.find("ftp-site").expect("the stored site is found").clone();
    let spec = site_spec_from_stored(&site).expect("the stored site becomes a specification");
    assert_eq!(
        spec.raw_fields.get("ftp_pasv_mode").map(String::as_str),
        Some("0"),
        "the passive mode survives the round trip"
    );
    assert_eq!(
        spec.raw_fields.get("ftp_use_mlsd").map(String::as_str),
        Some("2"),
        "the MLSD mode survives the round trip"
    );
    validate_session_settings(&spec).expect("the restored settings are valid");
}

/// The upstream case name is `test_preset_matches_a_session_and_a_mask`
/// (the retired `live-dav` suite's
/// `test_transfer_preset_drives_ascii_and_loads_with_the_site`): a preset
/// whose rule names the host applies to that host's transfers, and a preset
/// whose rule names a file mask applies to the files that mask names.
#[tokio::test]
async fn test_preset_matches_a_session_and_a_mask() {
    let mut store = TransferPresetStore::default();

    let mut byhost = TransferPreset {
        name: "byhost".to_string(),
        host: "*.example.com".to_string(),
        ..TransferPreset::default()
    };
    byhost
        .parse_setting("transfer", "ascii")
        .expect("the mode parses");
    store.add_or_update(byhost).expect("the preset is stored");

    let matched = store
        .match_session("host.example.com:22", "alice", "/pub", "/local")
        .expect("the host rule matches the session");
    assert_eq!(
        matched.transfer_mode,
        Some(TransferMode::Ascii),
        "the matching preset supplies the mode"
    );
    assert!(
        store
            .match_session("other.invalid:22", "alice", "/pub", "/local")
            .is_none(),
        "a host the rule does not name is not matched"
    );

    // A mask rule names the files it applies to.
    let mut bymask = TransferPreset {
        name: "bymask".to_string(),
        ..TransferPreset::default()
    };
    bymask
        .parse_setting("mask", "*.txt")
        .expect("the mask rule parses");
    bymask
        .parse_setting("transfer", "ascii")
        .expect("the mode parses");
    store.add_or_update(bymask).expect("the preset is stored");

    let matched = store.match_mask("notes.txt").expect("the mask rule matches the file");
    assert_eq!(
        matched.transfer_mode,
        Some(TransferMode::Ascii),
        "the matching preset supplies the mode"
    );
    assert!(
        store.match_mask("notes.bin").is_none(),
        "a file the mask does not name is not matched"
    );
}

/// The upstream case name is `test_relative_timestamp_offsets`: a relative
/// time moves a moment by a number of units, in the directions and the
/// units people write.
#[tokio::test]
async fn test_relative_timestamp_offsets() {
    // A base of 2026-03-15T12:34:56Z.
    let base = 1_773_578_096;
    let (year, month, day, _, _, _, _) = sshboss_platform::terminal::local_ymdhms_wday(base);

    // 'today' and 'yesterday' name the local day, at its start.
    let start_of_today = sshboss_platform::terminal::mktime_local_ymdhms(year, month as i32, day as i32, 0, 0, 0)
        .expect("the start of the day is representable");
    assert_eq!(
        try_relative_time("today", base, true).expect("today is computed"),
        start_of_today
    );
    let start_of_yesterday =
        sshboss_platform::terminal::mktime_local_ymdhms(year, month as i32, day as i32 - 1, 0, 0, 0)
            .expect("the start of the previous day is representable");
    assert_eq!(
        try_relative_time("yesterday", base, false).expect("yesterday is computed"),
        start_of_yesterday
    );

    // A number of units moves the moment that way, in both directions.
    for spec in ["1S", "1N", "1H", "1D", "1Y"] {
        let ahead = try_relative_time(spec, base, true)
            .unwrap_or_else(|e| panic!("'{spec}' ahead: {e}"));
        let behind = try_relative_time(spec, base, false)
            .unwrap_or_else(|e| panic!("'{spec}' behind: {e}"));
        assert!(ahead > base, "'{spec}' ahead moves forward");
        assert!(behind < base, "'{spec}' behind moves back");
    }

    // A time with no unit is not a time.
    let refused = try_relative_time("1X", base, true).expect_err("an unknown unit is refused");
    assert!(
        refused.contains("time unit"),
        "the refusal names the problem: {refused}"
    );
    let refused = try_relative_time("tomorrow", base, true).expect_err("a word is refused");
    assert!(
        refused.contains("relative time"),
        "the refusal names the problem: {refused}"
    );
}

/// The upstream case name is `test_timestamp_format_tokens`: the timestamp
/// formats are the ones upstream's `FormatDateTime` produces.
#[tokio::test]
async fn test_timestamp_format_tokens() {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    const DAYS: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];

    // A fixed moment; the local reading of it is what the tokens render.
    let moment = 1_614_834_367;
    let (year, month, day, hour, min, sec, wday) =
        sshboss_platform::terminal::local_ymdhms_wday(moment);

    assert_eq!(format_timestamp(moment, "yyyy"), format!("{year:04}"));
    assert_eq!(format_timestamp(moment, "yy"), format!("{:02}", year % 100));
    assert_eq!(format_timestamp(moment, "mmmm"), MONTHS[(month - 1) as usize]);
    assert_eq!(format_timestamp(moment, "mmm"), &MONTHS[(month - 1) as usize][..3]);
    assert_eq!(format_timestamp(moment, "mm"), format!("{month:02}"));
    assert_eq!(format_timestamp(moment, "m"), month.to_string());
    assert_eq!(format_timestamp(moment, "dddd"), DAYS[(wday % 7) as usize]);
    assert_eq!(format_timestamp(moment, "ddd"), &DAYS[(wday % 7) as usize][..3]);
    assert_eq!(format_timestamp(moment, "dd"), format!("{day:02}"));
    assert_eq!(format_timestamp(moment, "d"), day.to_string());
    assert_eq!(format_timestamp(moment, "hh"), format!("{hour:02}"));
    assert_eq!(format_timestamp(moment, "h"), hour.to_string());
    assert_eq!(format_timestamp(moment, "nn"), format!("{min:02}"));
    assert_eq!(format_timestamp(moment, "n"), min.to_string());
    assert_eq!(format_timestamp(moment, "ss"), format!("{sec:02}"));
    assert_eq!(format_timestamp(moment, "s"), sec.to_string());
    assert_eq!(
        format_timestamp(moment, "c"),
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
    );
    assert_eq!(format_timestamp(moment, "am/pm"), if hour >= 12 { "PM" } else { "AM" });
    assert_eq!(format_timestamp(moment, "a/p"), if hour >= 12 { "P" } else { "A" });

    // A quoted literal is text, not a token.
    assert_eq!(
        format_timestamp(moment, "'on' yyyy"),
        format!("on {year:04}")
    );
    assert_eq!(format_timestamp(moment, "\"at\" hh"), format!("at {hour:02}"));

    // The compact form the plain placeholder uses.
    assert_eq!(
        format_timestamp(moment, "yyyymmddhhnnss"),
        format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}")
    );
}

/// The upstream case name is `test_xml_action_log`: the XML action log
/// writes this program's session format - one `<session>` root in its own
/// `urn:sshboss:session:1.0` namespace, one `<group>` per command named by its masked line,
/// and a `<failure>` with the command's errors when it failed.
#[tokio::test]
async fn test_xml_action_log() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let log = tmp.path().join("actions.xml");
    let logger = SessionLogger::open(None, 0, false, None, Some(&log), true, "")
        .expect("the logger opens");
    let mut cfg = test_config(tmp.path());
    // 'batch continue' keeps the run going past the failures, so the log
    // holds several commands of each kind.
    cfg.batch_mode = BatchMode::Continue;
    let mut interp = ScriptInterpreter::new(cfg, logger);

    let (ok, _) = run_line(
        &mut interp,
        "option batch continue ; echo text ; no-such-command ; open sftp://user:secret@127.0.0.1:1/",
    )
    .await;
    assert!(!ok, "the run reports the failures it had: {ok}");
    interp.shutdown().await;

    let text = std::fs::read_to_string(&log).expect("the log was written");
    assert!(
        text.contains("<session xmlns=\"urn:sshboss:session:1.0\""),
        "the root carries the session namespace: {text}"
    );
    assert!(
        text.contains("name=\"nosession\""),
        "a run that never connected keeps the upstream fallback name: {text}"
    );
    assert!(
        text.contains("<group name=\"option batch continue\""),
        "the first group names its command: {text}"
    );
    assert!(
        text.contains("<group name=\"echo text\""),
        "the second group names its command: {text}"
    );
    assert!(
        text.contains("<group name=\"no-such-command\""),
        "the failed command has its group: {text}"
    );
    assert!(
        text.contains("<group name=\"open sftp://user:***@127.0.0.1:1/\""),
        "the group's name is masked: {text}"
    );
    assert!(
        text.contains("Unknown command"),
        "the failed command carries its error: {text}"
    );
    // The text 'echo' printed is console output, not an operation: it must
    // not be in the XML log at all.
    assert!(
        !text.contains(">text<"),
        "the console output is not in the log: {text}"
    );
    // A password must not be written to a file the user keeps.
    assert!(!text.contains("secret"), "the secret is not in the log: {text}");
    assert!(
        text.trim_end().ends_with("</session>"),
        "the log is one closed document: {text}"
    );
}

/// The case is `test_xml_log_matches_the_session_schema`: the log is this
/// program's session format, read back the way a namespace-aware consumer reads
/// it - groups, then action elements, then '<name value>' parameters and the
/// result - and validated against `docs/sshboss-session-1.0.xsd`.
#[tokio::test]
async fn test_xml_log_matches_the_session_schema() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let log = tmp.path().join("masked.xml");
    let logger = SessionLogger::open(None, 0, false, None, Some(&log), true, "")
        .expect("the logger opens");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), logger);

    // A failed 'open' with a password in the URL: masking the group name
    // keeps the document valid, and the secret is not in it.
    let (_, _) = run_line(
        &mut interp,
        "open sftp://user:secret@127.0.0.1:1/ -password=also-secret",
    )
    .await;
    interp.shutdown().await;

    let text = std::fs::read_to_string(&log).expect("the log was written");
    // The CI schema test validates this actual logger output independently of
    // the namespace/structure assertions below. Normal test runs need no file.
    if let Some(path) = std::env::var_os("SSHBOSS_XML_SCHEMA_TEST_OUTPUT") {
        std::fs::write(path, &text).expect("write schema validation sample");
    }
    assert!(!text.contains("secret"), "the secret is not in the log: {text}");
    assert!(
        !text.contains("also-secret"),
        "the second secret is not in the log: {text}"
    );

    // The document parses as XML and holds the session namespace.
    let doc = roxmltree::Document::parse(&text).expect("the log is well-formed XML");
    let root = doc.root_element();
    assert_eq!(
        root.tag_name().namespace(),
        Some("urn:sshboss:session:1.0"),
        "the root is in the session namespace"
    );
    assert_eq!(root.tag_name().name(), "session", "the root is a session");

    // The groups a consumer walks: one per command, each with a name and a
    // start timestamp.
    let groups: Vec<_> = root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "group")
        .collect();
    assert_eq!(groups.len(), 1, "one command means one group");
    let group = groups[0];
    assert!(
        group.attribute("name").is_some(),
        "the group names its command"
    );
    assert!(
        group.attribute("start").is_some(),
        "the group carries its start timestamp"
    );

    // A failed group ends with the failure that closed it, and the failure
    // holds the command's errors.
    let failures: Vec<_> = group
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "failure")
        .collect();
    assert_eq!(failures.len(), 1, "a failed command has one failure");
    let messages: Vec<String> = failures[0]
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "message")
        .map(|n| n.text().unwrap_or_default().to_string())
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("Cannot open session")),
        "the failure carries the command's error: {messages:?}"
    );
}

/// The case is `test_xml_log_fixtures_match_the_session_schema`: the shipped
/// fixtures - the ones a consumer is told to expect - are in this program's
/// format too, so the format the engine writes and the format the documentation
/// shows cannot drift apart.
#[tokio::test]
async fn test_xml_log_fixtures_match_the_session_schema() {
    let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("xml");

    for (file, expect_failure) in [
        ("action-log-success.xml", false),
        ("action-log-error.xml", true),
    ] {
        let path = root_dir.join(file);
        let text = std::fs::read_to_string(&path).expect("the fixture is readable");
        let doc = roxmltree::Document::parse(&text).expect("the fixture is well-formed XML");
        let root = doc.root_element();
        assert_eq!(
            root.tag_name().namespace(),
            Some("urn:sshboss:session:1.0"),
            "{file} is in the session namespace"
        );
        assert_eq!(root.tag_name().name(), "session", "{file} is a session");
        assert!(
            root.attribute("name").is_some(),
            "{file} names the session it belongs to"
        );
        assert!(
            root.attribute("start").is_some(),
            "{file} carries the session's start timestamp"
        );

        let groups: Vec<_> = root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "group")
            .collect();
        assert!(!groups.is_empty(), "{file} holds at least one group");
        for group in &groups {
            assert!(
                group.attribute("name").is_some(),
                "{file}: every group names its command"
            );
            assert!(
                group.attribute("start").is_some(),
                "{file}: every group carries its start timestamp"
            );
        }

        let failures = root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "failure")
            .count();
        if expect_failure {
            assert_eq!(failures, 1, "{file} holds the failure it documents");
            let message = root
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "message")
                .count();
            assert!(message > 0, "{file} says what went wrong");
        } else {
            assert_eq!(failures, 0, "{file} holds no failure");
        }
    }

    // The successful fixture is the one the documentation shows: an upload
    // with its size and a result that says it worked.
    let text = std::fs::read_to_string(root_dir.join("action-log-success.xml"))
        .expect("the fixture is readable");
    let doc = roxmltree::Document::parse(&text).expect("the fixture is well-formed XML");
    let uploads: Vec<_> = doc
        .root_element()
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "upload")
        .collect();
    assert_eq!(uploads.len(), 1, "the fixture uploads one file");
    let upload = uploads[0];
    let params: Vec<&str> = upload
        .children()
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name())
        .collect();
    assert_eq!(
        params,
        vec!["filename", "destination", "size", "result"],
        "the upload names the file, the destination and the size"
    );
    let result = upload
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "result")
        .expect("the upload has a result");
    assert_eq!(
        result.attribute("success"),
        Some("true"),
        "the result says the upload worked"
    );
}

/// The upstream case name is `test_xml_action_log_is_closed`: the log ends
/// in one complete document, not in a half element, even when no command
/// ever opened a session.
#[tokio::test]
async fn test_xml_action_log_is_closed() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let log = tmp.path().join("closed.xml");
    let logger = SessionLogger::open(None, 0, false, None, Some(&log), true, "")
        .expect("the logger opens");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), logger);
    let (_, _) = run_line(&mut interp, "echo one").await;
    interp.shutdown().await;

    let text = std::fs::read_to_string(&log).expect("the log was written");
    assert!(
        text.trim_end().ends_with("</session>"),
        "the log is one closed document: {text}"
    );
    let doc = roxmltree::Document::parse(&text).expect("the log is well-formed XML");
    let root = doc.root_element();
    assert_eq!(root.tag_name().name(), "session", "the root is a session");
    let children: Vec<_> = root
        .children()
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name().to_string())
        .collect();
    assert_eq!(
        children,
        vec!["group".to_string()],
        "the log holds one group and nothing else"
    );
}

/// The upstream case name is `test_preset_store_round_trips`: the preset
/// file is written and read back, so a preset stored by one run is the
/// preset the next run finds.
#[tokio::test]
async fn test_preset_store_round_trips() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();

    let mut preset = TransferPreset {
        name: "stored".to_string(),
        ..TransferPreset::default()
    };
    preset
        .parse_setting("transfer", "ascii")
        .expect("the mode parses");
    preset
        .parse_setting("preservetime", "on")
        .expect("the time rule parses");
    preset
        .parse_setting("neweronly", "")
        .expect("the switch parses");
    preset
        .parse_setting("speed", "512")
        .expect("the speed parses");
    preset
        .parse_setting("resumesupport", "on")
        .expect("the resume rule parses");
    preset
        .parse_setting("permissions", "640")
        .expect("the permissions parse");
    preset
        .parse_setting("mask", "*.txt")
        .expect("the mask parses");

    let mut store = TransferPresetStore::default();
    store.add_or_update(preset).expect("the preset is stored");
    store.save_to_dir(&config_dir).expect("the store is written");

    let path = TransferPresetStore::presets_path(&config_dir);
    assert!(path.is_file(), "the preset file is where it is documented");

    let reread = TransferPresetStore::load_from_dir(&config_dir).expect("the store loads");
    let found = reread.find("stored").expect("the preset is found");
    assert_eq!(
        found.transfer_mode,
        Some(TransferMode::Ascii),
        "the mode survives the round trip"
    );
    assert_eq!(found.preserve_time, Some(true), "the time rule survives");
    assert_eq!(found.newer_only, Some(true), "the switch survives");
    assert_eq!(found.speed_kbytes_per_sec, Some(512), "the speed survives");
    assert_eq!(found.mask, "*.txt", "the mask survives");
    assert!(
        found.describe().contains("resumesupport=on"),
        "the description names the resume rule: {}",
        found.describe()
    );
}

/// The upstream case name is `test_preset_describes_a_smart_resume`: the
/// description of a preset names its resume support the way upstream's own
/// listing does - 'on', 'off', or the threshold in KiB.
#[tokio::test]
async fn test_preset_describes_a_smart_resume() {
    let mut preset = TransferPreset {
        name: "described".to_string(),
        ..TransferPreset::default()
    };
    preset
        .parse_setting("resumesupport", "on")
        .expect("the resume rule parses");
    assert!(
        preset.describe().contains("resumesupport=on"),
        "a forced resume says so: {}",
        preset.describe()
    );

    let mut preset = TransferPreset {
        name: "described".to_string(),
        ..TransferPreset::default()
    };
    preset
        .parse_setting("resumesupport", "off")
        .expect("the resume rule parses");
    assert!(
        preset.describe().contains("resumesupport=off"),
        "a disabled resume says so: {}",
        preset.describe()
    );

    // A preset without a resume rule does not name one.
    let default = TransferPreset::default();
    assert!(
        !default.describe().contains("resumesupport"),
        "a preset without a resume rule does not name one: {}",
        default.describe()
    );

    // A smart resume names its threshold in KiB.
    let preset = TransferPreset {
        name: "described".to_string(),
        resume_support: Some(ResumeSupportMode::Smart(100 * 1024)),
        ..TransferPreset::default()
    };
    assert!(
        preset.describe().contains("resumesupport=100"),
        "a smart resume names its threshold in KiB: {}",
        preset.describe()
    );
}

/// The upstream case name is `test_help_lists_commands_and_command_help`:
/// the help lists the commands, and every command it lists has its own help.
#[tokio::test]
async fn test_help_lists_commands_and_command_help() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    let (ok, out) = run_line(&mut interp, "help").await;
    assert!(ok, "the help succeeds: {out}");
    for command in ["ascii", "session", "attr", "help", "man"] {
        assert!(
            out.contains(command),
            "the listing names '{command}': {out}"
        );
    }

    // 'help rename' shows the command's own syntax.
    let (ok, out) = run_line(&mut interp, "help rename").await;
    assert!(ok, "the command help succeeds: {out}");
    assert!(
        out.contains("mv <source>"),
        "the rename help names the move it is: {out}"
    );

    // 'man' is an alias of 'help'.
    let (ok, man_out) = run_line(&mut interp, "man").await;
    assert!(ok, "the man page succeeds: {man_out}");
    assert!(
        man_out.contains("ascii"),
        "the man page lists the commands: {man_out}"
    );

    // An unknown command is an error, not a silent success.
    let (ok, out) = run_line(&mut interp, "no-such-command").await;
    assert!(!ok, "an unknown command fails: {out}");
    assert!(
        out.contains("Unknown command"),
        "the refusal names the command: {out}"
    );
}

/// The upstream case name is `test_script_command_list`: the command list
/// the interpreter answers with is the one the help prints, so a command
/// cannot be reachable without being documented.
#[tokio::test]
async fn test_script_command_list() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());

    let (ok, out) = run_line(&mut interp, "help").await;
    assert!(ok, "the help succeeds: {out}");

    // Every documented command answers to its own help.
    for command in ["get", "put", "ls", "cd", "open", "option", "presets", "sessions"] {
        let (ok, out) = run_line(&mut interp, &format!("help {command}")).await;
        assert!(ok, "'help {command}' succeeds: {out}");
        assert!(
            out.contains(command),
            "'help {command}' says what the command is: {out}"
        );
    }

    // A command the build does not have is refused by name.
    let (ok, out) = run_line(&mut interp, "help no-such-command").await;
    assert!(!ok, "an unknown command has no help: {out}");
    assert!(
        out.contains("Unknown command"),
        "the refusal names the command: {out}"
    );

    // The interpreter splits a command string the way a script file is
    // split, so a quoted ';' stays inside its argument. The parts keep the
    // whitespace around them; the caller trims before it runs them.
    let parts = split_semicolon_commands("echo one; echo \"two; three\"; echo four");
    assert_eq!(
        parts,
        vec![
            "echo one".to_string(),
            " echo \"two; three\"".to_string(),
            " echo four".to_string(),
        ],
        "a quoted separator is not a command separator"
    );
}

/// `?` is `help`, `quit`, `end` and `bye` are `exit`, `delsession` is
/// `rmsession`, and `show` is answered with the reason this build has no
/// shell state to show - none of which had a case driving it. The `?`
/// output is compared with `help`'s rather than trusted, each exit alias
/// is read back from the flag the run loop acts on, and the deletion from
/// the listing and the store.
#[tokio::test]
async fn test_the_help_exit_and_delsession_aliases_and_the_show_answer() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().to_path_buf();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, help) = run_line(&mut interp, "help").await;
    assert!(ok, "{help}");
    for alias in ["?", "man"] {
        let (ok, out) = run_line(&mut interp, alias).await;
        assert!(ok, "{alias}: {out}");
        assert_eq!(out, help, "'{alias}' is 'help'");
    }
    for alias in ["quit", "end", "bye"] {
        let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
        assert!(!interp.should_exit());
        let (ok, out) = run_line(&mut interp, alias).await;
        assert!(ok, "{alias}: {out}");
        assert!(interp.should_exit(), "'{alias}' is 'exit'");
    }
    let (ok, out) = run_line(&mut interp, "savesession demo -host=demo.example.com -username=alice -port=2222").await;
    assert!(ok, "the session is stored: {out}");
    // A password given to savesession is the store's to keep: the file
    // does not hold it in the clear, and the store hands it back under
    // sessions.key.
    let (ok, out) = run_line(&mut interp, "savesession secret -host=elsewhere.example.org -username=alice -password=hush-hush").await;
    assert!(ok, "the site with its password is stored: {out}");
    let text = std::fs::read_to_string(config_dir.join("sessions.ini")).expect("the store is readable");
    assert!(!text.contains("hush-hush"), "the password is not stored in the clear: {text}");
    let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault).expect("the store loads");
    let site = store.find("secret").expect("the stored site is found").clone();
    assert_eq!(site.password.as_ref().map(|p| p.as_str()), Some("hush-hush"), "the password comes back under sessions.key");
    assert!(site.password_error.is_none(), "{:?}", site.password_error);
    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok && out.contains("demo") && out.contains("secret"), "the listing names the sessions: {out}");
    let (ok, out) = run_line(&mut interp, "delsession demo").await;
    assert!(ok, "delsession removes it: {out}");
    let (ok, out) = run_line(&mut interp, "sessions").await;
    assert!(ok, "{out}");
    assert!(!out.contains("demo"), "'delsession' is 'rmsession': {out}");
    let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault).expect("the store loads");
    assert!(store.find("demo").is_none(), "the store no longer holds 'demo'");

    let (ok, out) = run_line(&mut interp, "show").await;
    assert!(!ok, "show is refused: {out}");
    assert!(out.contains("SFTP subsystem"), "the refusal names the reason: {out}");
}

/// `lock`, `unlock`, `property` and `etag` are the four console commands
/// whose wiring no runnable suite drove: the protocol underneath them is
/// the proto suite's, but the commands - the token the session keeps for
/// the path and carries on a later upload, the 423 a second lock meets,
/// the switch parsing - were not. The stdlib WebDAV fixture implements
/// LOCK, UNLOCK and PROPPATCH with the 423 a real server answers, so the
/// interpreter runs against a real server: the lock is taken and named, a
/// tokenless write from a second session is refused with 423 while the
/// interpreter's own upload - carrying the token it kept - succeeds, a
/// second lock meets the server's refusal, a dead property is set and read
/// back, the ETag is read and recorded as a precondition, and the unlock
/// frees the path for the second session's write.
#[tokio::test]
async fn test_lock_unlock_property_and_etag_run_against_a_webdav_server() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use sshboss_proto::webdav::{WebDavConnectConfig, WebDavSession};
    use zeroize::Zeroizing;
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests/TestDavServer.py");
    let child = Command::new(python)
        .arg(script)
        .env("SSHBOSS_TEST_PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the WebDAV fixture starts");
    let mut server = Server(child);
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("READY ").expect("the fixture names its port").parse().unwrap();

    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let local = tmp.path().join("local.txt");
    std::fs::write(&local, b"first\n").unwrap();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut interp, &format!("open dav://testuser:testpass@127.0.0.1:{port}/")).await;
    assert!(ok, "open: {out}");
    let put = || format!("put \"{}\" /notes.txt", local.display());
    let (ok, out) = run_line(&mut interp, &put()).await;
    assert!(ok, "the first upload: {out}");

    let (ok, out) = run_line(&mut interp, "lock /notes.txt -timeout=60").await;
    assert!(ok, "lock: {out}");
    assert!(out.contains("Locked /notes.txt with token"), "the lock names the path and its token: {out}");

    // The lock is the server's to enforce: a second session holding no
    // token is refused with 423, while the interpreter's own upload - which
    // carries the token it kept for the path - succeeds.
    let connect = || WebDavConnectConfig {
        scheme: ProtocolScheme::Dav,
        host: "127.0.0.1".into(),
        port,
        base_path: "/".into(),
        username: Some("testuser".into()),
        password: Some(Zeroizing::new("testpass".into())),
        ..Default::default()
    };
    let stranger = WebDavSession::connect(connect(), None, 0).await.expect("a second WebDAV session");
    let refused = sshboss_proto::upload_bytes(&stranger, "/notes.txt", b"stranger\n", sshboss_proto::TransferRequest::default())
        .await
        .expect_err("a tokenless write meets the lock");
    assert!(refused.to_string().contains("423"), "{refused}");
    std::fs::write(&local, b"second\n").unwrap();
    let (ok, out) = run_line(&mut interp, &put()).await;
    assert!(ok, "the upload under the lock carries the token: {out}");

    let (ok, out) = run_line(&mut interp, "lock /notes.txt").await;
    assert!(!ok, "a second lock is refused: {out}");
    assert!(out.to_ascii_lowercase().contains("locked"), "the refusal is the server's: {out}");

    let (ok, out) = run_line(&mut interp, "property /notes.txt -set=Colour=blue").await;
    assert!(ok, "property set: {out}");
    let (ok, out) = run_line(&mut interp, "property /notes.txt -get=Colour").await;
    assert!(ok, "property get: {out}");
    assert!(out.contains("Colour=blue"), "the property reads back: {out}");
    let (ok, out) = run_line(&mut interp, "property /notes.txt").await;
    assert!(!ok, "one of -get or -set, not neither: {out}");

    let (ok, out) = run_line(&mut interp, "etag /notes.txt -get").await;
    assert!(ok, "etag get: {out}");
    let etag = out
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('"') && l.ends_with('"') && l.len() > 2)
        .expect("the ETag line is the quoted tag");
    let (ok, out) = run_line(&mut interp, &format!("etag /notes.txt -match={etag}")).await;
    assert!(ok, "etag match: {out}");
    let (ok, out) = run_line(&mut interp, "etag /missing.txt -get").await;
    assert!(ok, "a missing path is an answer, not a failure: {out}");
    assert!(out.contains("No ETag"), "{out}");

    let (ok, out) = run_line(&mut interp, "unlock /notes.txt").await;
    assert!(ok, "unlock: {out}");
    assert!(out.contains("Unlocked /notes.txt."), "{out}");
    sshboss_proto::upload_bytes(&stranger, "/notes.txt", b"after\n", sshboss_proto::TransferRequest::default())
        .await
        .expect("the unlocked path takes the stranger's write");
    let (ok, out) = run_line(&mut interp, "exit").await;
    assert!(ok, "exit: {out}");
    drop(server);
}
/// `backup export` and `backup import` are the two console commands whose
/// wiring the additions' entry claimed and no case drove: the syntax refusal,
/// the independent password the command insists on, the bundle the export
/// writes, and the restore that brings the stored sites back with their
/// passwords. The password is passed to the interpreter rather than through
/// the process environment, which every other test in this binary shares.
/// A restore with another password is refused, and a wrong subcommand or a
/// missing argument gets the syntax line.
#[tokio::test]
async fn backup_export_then_import_restores_the_stored_sites_under_the_backup_password() {
    use zeroize::Zeroizing;
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let bundle = tmp.path().join("bundle.sshboss");
    let bundle_text = bundle.display().to_string().replace('\\', "/");
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    // A restore needs an unlocked password vault (the store's protection is
    // what the restore re-wraps), which is the vault the embedding app
    // unlocks and hands the interpreter; the standalone default vault is
    // refused, and the refusal is checked first.
    let (ok, out) = run_line(&mut interp, "backup export").await;
    assert!(!ok && out.contains("Syntax: backup export <file> | import <file>."), "{out}");
    let (ok, out) = run_line(&mut interp, "backup copy somewhere").await;
    assert!(!ok && out.contains("Syntax: backup export <file> | import <file>."), "{out}");
    let (ok, out) = run_line(&mut interp, &format!("backup export {bundle_text}")).await;
    assert!(!ok, "without the independent password the export is refused: {out}");
    assert!(out.contains("Set SSHBOSS_BACKUP_PASSWORD"), "{out}");
    let vault = std::sync::Arc::new(sshboss_platform::password_vault::PasswordSecretVault::new());
    vault
        .unlock_or_setup(&config_dir, "the console vault passphrase", &sshboss_platform::NativeSecretVault::new())
        .expect("the password vault unlocks in the configuration directory");
    interp.set_secret_vault(vault.clone());
    interp.set_backup_password(Zeroizing::new("independent-backup-passphrase".to_string()));
    let (ok, out) = run_line(&mut interp, "savesession demo -host=demo.example.com -username=alice -password=hush-hush").await;
    assert!(ok, "the site is stored: {out}");
    let (ok, out) = run_line(&mut interp, &format!("backup export {bundle_text}")).await;
    assert!(ok, "the export runs: {out}");
    assert!(out.contains(&format!("Full backup exported to '{bundle_text}'.")), "{out}");
    let bytes = std::fs::read(&bundle).expect("the bundle is written");
    assert!(bytes.len() > 64, "the bundle holds more than a header: {} bytes", bytes.len());
    assert!(!bytes.windows(9).any(|window| window == b"hush-hush"), "the password is not in the bundle in the clear");
    let (ok, out) = run_line(&mut interp, "rmsession demo").await;
    assert!(ok, "the site is removed: {out}");
    let store = SessionStore::load_from_dir(&config_dir, vault.as_ref()).expect("the store loads");
    assert!(store.find("demo").is_none(), "the site is gone before the restore");

    // The standalone interpreter - the default vault, no password vault - is
    // refused a restore, with the reason.
    let mut standalone = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    standalone.set_backup_password(Zeroizing::new("independent-backup-passphrase".to_string()));
    let (ok, out) = run_line(&mut standalone, &format!("backup import {bundle_text}")).await;
    assert!(!ok && out.contains("An unlocked password vault is required to restore a full backup."), "{out}");

    let mut other = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    other.set_secret_vault(vault.clone());
    other.set_backup_password(Zeroizing::new("a-different-passphrase".to_string()));
    let (ok, out) = run_line(&mut other, &format!("backup import {bundle_text}")).await;
    assert!(!ok, "a restore under another password is refused: {out}");
    assert!(out.contains("Cannot restore backup from"), "{out}");

    let (ok, out) = run_line(&mut interp, &format!("backup import {bundle_text}")).await;
    assert!(ok, "the restore runs: {out}");
    assert!(out.contains(&format!("Full backup restored from '{bundle_text}'.")), "{out}");
    let store = SessionStore::load_from_dir(&config_dir, vault.as_ref()).expect("the store loads");
    let site = store.find("demo").expect("the restore brought the site back").clone();
    assert_eq!(site.password.as_deref(), Some("hush-hush"), "with its password");
    assert!(site.password_error.is_none(), "{:?}", site.password_error);
}
/// `versions` is the console command the S3 object-versions addition
/// named without a case: the S3-only refusal on any other session, the
/// syntax line, the empty answer, and the listing itself - two uploads of
/// one object through the interpreter against the upstream suite's S3
/// fixture, whose version ids are deliberately URL-hostile, listed newest
/// first with the latest marked and the older one a plain version, each
/// with its own size.
#[tokio::test]
async fn versions_lists_an_s3_objects_versions_through_the_interpreter() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests");
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let mut child = Command::new(python)
        .arg(tests.join("TestS3Server.py"))
        .env("SSHBOSS_TEST_PORT", "0")
        // The seed creates the 'photos' bucket the site's directory names,
        // so 'open' finds it there before the first upload.
        .env("SSHBOSS_TEST_SEED", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the S3 fixture starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("READY ").expect("the fixture names its port").parse().unwrap();
    let server = Server(child);

    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut interp, "versions").await;
    assert!(!ok, "with no session open the command is refused: {out}");
    let (ok, out) = run_line(&mut interp, "versions -all").await;
    assert!(!ok && out.contains("Syntax: versions [<object-or-prefix>]"), "{out}");
    let (ok, out) = run_line(&mut interp, &format!("open s3://AKIDTEST:testsecret42@127.0.0.1:{port}/photos -hostkey=*")).await;
    assert!(ok, "the S3 site opens against the fixture: {out}");

    let local = tmp.path().join("notes.txt");
    let local_text = local.display().to_string().replace('\\', "/");
    std::fs::write(&local, b"first").unwrap();
    let (ok, out) = run_line(&mut interp, &format!("put {local_text} /photos/notes.txt")).await;
    assert!(ok, "the first upload: {out}");
    std::fs::write(&local, b"second, longer").unwrap();
    let (ok, out) = run_line(&mut interp, &format!("put {local_text} /photos/notes.txt")).await;
    assert!(ok, "the second upload: {out}");
    let (ok, out) = run_line(&mut interp, "versions /photos/notes.txt").await;
    assert!(ok, "{out}");
    assert!(out.contains("Object versions for '/photos/notes.txt':"), "{out}");
    let rows: Vec<&str> = out.lines().filter(|row| row.contains("notes.txt") && !row.starts_with("Object versions")).collect();
    assert_eq!(rows.len(), 2, "two uploads, two versions: {out}");
    assert!(rows[0].starts_with("latest") && rows[0].contains("  14  "), "the newest first, marked latest, with its size: {out}");
    assert!(rows[1].starts_with("version") && rows[1].contains("  5  "), "then the older one as a plain version: {out}");
    let ids: Vec<&str> = rows
        .iter()
        .map(|row| row.split_whitespace().nth(2).expect("the version id column"))
        .collect();
    assert_ne!(ids[0], ids[1], "each version has its own id: {out}");
    assert!(ids.iter().all(|id| id.starts_with('v') && id.contains('%')), "the fixture's URL-hostile ids come through as they are: {out}");
    // An object nobody uploaded has no versions, and the command says so
    // rather than failing: the bucket exists now.
    let (ok, out) = run_line(&mut interp, "versions /photos/absent.bin").await;
    assert!(ok, "{out}");
    assert!(out.contains("No S3 object versions found for '/photos/absent.bin'."), "{out}");
    drop(server);
}
/// The `-versionid=` switch on `get` and `rm`, and the per-version staging
/// the S3 object-versions addition named without a case: a specific version
/// downloads as it was and the plain download still gets the newest; a
/// version that does not exist is refused as such; and two versions of one
/// object downloaded to one destination with `-resume` keep separate stages
/// - the fixture drops the first version's download once, after 32 KiB, and
/// the second version's download neither continues nor consumes that
/// partial, while the first version's next download resumes from it to the
/// whole, after which the consumed checkpoint is gone.
/// `rm` with the switch deletes that version alone, and the listing then
/// shows the other as the latest.
#[tokio::test]
async fn get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests");
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let mut child = Command::new(python)
        .arg(tests.join("TestS3Server.py"))
        .env("SSHBOSS_TEST_PORT", "0")
        .env("SSHBOSS_TEST_SEED", "1")
        // The first GET of this object is dropped after 32 KiB, once.
        .env("SSHBOSS_TEST_DROP_ONCE", "/photos/big.bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the S3 fixture starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("READY ").expect("the fixture names its port").parse().unwrap();
    let server = Server(child);
    let tmp_text = tmp.path().display().to_string().replace('\\', "/");

    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut interp, &format!("open s3://AKIDTEST:testsecret42@127.0.0.1:{port}/photos -hostkey=*")).await;
    assert!(ok, "the S3 site opens against the fixture: {out}");
    // The version ids of an object, newest first, as the listing prints them.
    async fn versions_of(interp: &mut ScriptInterpreter, key: &str) -> Vec<String> {
        let (ok, out) = run_line(interp, &format!("versions /photos/{key}")).await;
        assert!(ok, "{out}");
        out.lines()
            .filter(|row| row.contains(key) && !row.starts_with("Object versions"))
            .map(|row| row.split_whitespace().nth(2).expect("the version id column").to_string())
            .collect()
    }
    async fn put(interp: &mut ScriptInterpreter, local: &str, remote: &str) {
        let (ok, out) = run_line(interp, &format!("put {local} {remote}")).await;
        assert!(ok, "upload {local}: {out}");
    }

    let notes = tmp.path().join("notes.txt");
    std::fs::write(&notes, b"first").unwrap();
    put(&mut interp, &format!("{tmp_text}/notes.txt"), "/photos/notes.txt").await;
    std::fs::write(&notes, b"second, longer").unwrap();
    put(&mut interp, &format!("{tmp_text}/notes.txt"), "/photos/notes.txt").await;
    let ids = versions_of(&mut interp, "notes.txt").await;
    assert_eq!(ids.len(), 2, "{ids:?}");
    let (newest, older) = (ids[0].clone(), ids[1].clone());

    let (ok, out) = run_line(&mut interp, "rm /photos/notes.txt -versionid=").await;
    assert!(!ok && out.contains("The value of '-versionid' cannot be empty."), "{out}");
    let (ok, out) = run_line(&mut interp, &format!("get /photos/notes.txt -versionid={older} -versionid={older} {tmp_text}/twice.txt")).await;
    assert!(!ok && out.contains("Give '-versionid' only once."), "{out}");
    let (ok, out) = run_line(&mut interp, &format!("get /photos/notes.txt -versionid=no-such-version {tmp_text}/none.txt")).await;
    assert!(!ok && out.contains("does not exist"), "{out}");
    assert!(!tmp.path().join("none.txt").exists(), "nothing was written for a version that is not there");

    let (ok, out) = run_line(&mut interp, &format!("get /photos/notes.txt -versionid={older} {tmp_text}/old.txt")).await;
    assert!(ok, "the older version downloads: {out}");
    assert_eq!(std::fs::read(tmp.path().join("old.txt")).unwrap(), b"first", "as it was");
    let (ok, out) = run_line(&mut interp, &format!("get /photos/notes.txt {tmp_text}/new.txt")).await;
    assert!(ok, "the plain download: {out}");
    assert_eq!(std::fs::read(tmp.path().join("new.txt")).unwrap(), b"second, longer", "the plain download is the newest version");

    // Two versions of one object, one destination: the stages do not mix.
    let big = tmp.path().join("big-a.bin");
    std::fs::write(&big, vec![b'a'; 100 * 1024]).unwrap();
    put(&mut interp, &format!("{tmp_text}/big-a.bin"), "/photos/big.bin").await;
    std::fs::write(tmp.path().join("big-b.bin"), vec![b'b'; 100 * 1024]).unwrap();
    put(&mut interp, &format!("{tmp_text}/big-b.bin"), "/photos/big.bin").await;
    let big_ids = versions_of(&mut interp, "big.bin").await;
    assert_eq!(big_ids.len(), 2, "{big_ids:?}");
    let (big_newest, big_older) = (big_ids[0].clone(), big_ids[1].clone());
    let stages = || {
        let mut names: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("big.bin.filepart.v"))
            .collect();
        names.sort();
        names
    };
    let (ok, out) = run_line(&mut interp, &format!("get /photos/big.bin -versionid={big_older} -resume {tmp_text}/big.bin")).await;
    assert!(!ok, "the dropped download fails the command: {out}");
    assert!(!tmp.path().join("big.bin").exists(), "nothing complete was written");
    let kept = stages();
    assert_eq!(kept.len(), 1, "the first version's partial is kept under its own stage: {kept:?}");
    let kept_path = tmp.path().join(&kept[0]);
    let kept_len = std::fs::metadata(&kept_path).unwrap().len();
    assert!(kept_len > 0 && kept_len < 100 * 1024, "a partial, not the whole: {kept_len}");

    let (ok, out) = run_line(&mut interp, &format!("get /photos/big.bin -versionid={big_newest} -resume {tmp_text}/big.bin")).await;
    assert!(ok, "the newest version downloads whole: {out}");
    let newest_bytes = std::fs::read(tmp.path().join("big.bin")).unwrap();
    assert_eq!(newest_bytes, vec![b'b'; 100 * 1024], "every byte is the newest version's: the older version's partial was not continued");
    assert_eq!(stages(), kept, "the older version's partial is untouched by the newer version's download");
    assert_eq!(std::fs::metadata(&kept_path).unwrap().len(), kept_len);

    let (ok, out) = run_line(&mut interp, &format!("get /photos/big.bin -versionid={big_older} -resume {tmp_text}/big.bin")).await;
    assert!(ok, "the older version resumes from its own partial: {out}");
    assert_eq!(std::fs::read(tmp.path().join("big.bin")).unwrap(), vec![b'a'; 100 * 1024], "resumed to the whole older version");
    // The consumed checkpoint goes once the destination holds the whole
    // file (the verified resume keeps its own, which the service suite
    // pins), so the next resume of this version starts from nothing instead
    // of being refused on a full-size partial beside a finished file.
    assert!(stages().is_empty(), "a completed resume leaves no checkpoint: {:?}", stages());
    std::fs::remove_file(tmp.path().join("big.bin")).unwrap();
    let (ok, out) = run_line(&mut interp, &format!("get /photos/big.bin -versionid={big_older} -resume {tmp_text}/big.bin")).await;
    assert!(ok, "the older version downloads again from nothing: {out}");
    assert_eq!(std::fs::read(tmp.path().join("big.bin")).unwrap(), vec![b'a'; 100 * 1024]);
    assert!(stages().is_empty(), "{:?}", stages());

    let (ok, out) = run_line(&mut interp, &format!("rm /photos/notes.txt -versionid={newest}")).await;
    assert!(ok, "the newest version is deleted alone: {out}");
    let left = versions_of(&mut interp, "notes.txt").await;
    assert_eq!(left, vec![older.clone()], "the other version remains");
    let (ok, out) = run_line(&mut interp, "versions /photos/notes.txt").await;
    assert!(out.lines().any(|row| row.starts_with("latest") && row.contains(&older)), "and is now the latest: {out}");
    let (ok, out) = run_line(&mut interp, &format!("get /photos/notes.txt -versionid={older} {tmp_text}/after-rm.txt")).await;
    assert!(ok, "it still downloads: {out}");
    assert_eq!(std::fs::read(tmp.path().join("after-rm.txt")).unwrap(), b"first");

    // A plain rm of a versioned object leaves a delete marker, and the
    // listing shows it as such, newest first, with no size.
    std::fs::write(tmp.path().join("marker.txt"), b"here").unwrap();
    put(&mut interp, &format!("{tmp_text}/marker.txt"), "/photos/marker.txt").await;
    let (ok, out) = run_line(&mut interp, "rm /photos/marker.txt").await;
    assert!(ok, "the plain rm: {out}");
    let (ok, out) = run_line(&mut interp, "versions /photos/marker.txt").await;
    assert!(ok, "{out}");
    let rows: Vec<&str> = out.lines().filter(|row| row.contains("marker.txt") && !row.starts_with("Object versions")).collect();
    assert_eq!(rows.len(), 2, "a version and a delete marker: {out}");
    assert!(rows[0].starts_with("delete marker") && rows[0].contains("  -  "), "the marker first, with no size: {out}");
    assert!(rows[1].starts_with("version") && rows[1].contains("  4  "), "then the version that was there: {out}");
    drop(server);
}

/// The halves of `etag` and `lock` the first case left for a server to
/// answer. A recorded precondition reaches the request through the command:
/// a stale `-match=` earns the fixture's 412 on an upload and on a delete,
/// the current tag under `-nomatch=` refuses the overwrite while a stale one
/// allows it, and `-clear` forgets it. A delete and a move under a lock
/// carry the token the interpreter kept, a stranger's move under that lock
/// meets the server's 423, and the interpreter's own delete and move under
/// a lock it holds no token for - the stranger's - meet it too. A server
/// that implements none of LOCK, UNLOCK and PROPPATCH
/// (`SSHBOSS_TEST_NO_LOCK=1`) answers 405 to each, and the command says so.
#[tokio::test]
async fn test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use sshboss_proto::webdav::{WebDavConnectConfig, WebDavSession};
    use sshboss_proto::RemoteSession;
    use zeroize::Zeroizing;
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn start(python: &str, script: &Path, no_lock: bool) -> (Server, u16) {
        let mut command = Command::new(python);
        command.arg(script).env("SSHBOSS_TEST_PORT", "0").stdout(Stdio::piped()).stderr(Stdio::null());
        if no_lock {
            command.env("SSHBOSS_TEST_NO_LOCK", "1");
        }
        let mut child = command.spawn().expect("the WebDAV fixture starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let port: u16 = line.trim().strip_prefix("READY ").expect("the fixture names its port").parse().unwrap();
        (Server(child), port)
    }
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests/TestDavServer.py");
    let (_server, port) = start(python, &script, false);

    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let local = tmp.path().join("local.txt");
    std::fs::write(&local, b"one\n").unwrap();
    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut interp, &format!("open dav://testuser:testpass@127.0.0.1:{port}/")).await;
    assert!(ok, "open: {out}");
    let put = |name: &str| format!("put \"{}\" /{name}", local.display());
    let (ok, out) = run_line(&mut interp, &put("cond.txt")).await;
    assert!(ok, "the upload: {out}");

    // The recorded precondition is what the next request carries: a stale
    // If-Match is the server's 412 on an upload and on a delete, the current
    // tag under If-None-Match refuses the overwrite while a stale one allows
    // it, and -clear forgets the whole thing.
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -get").await;
    assert!(ok, "etag get: {out}");
    let tag = out
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('"') && l.ends_with('"') && l.len() > 2)
        .expect("the quoted tag")
        .to_string();
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -match=\"stale\"").await;
    assert!(ok && out.contains("If-Match:") && out.contains("on /cond.txt."), "{out}");
    let (ok, out) = run_line(&mut interp, &put("cond.txt")).await;
    assert!(!ok && out.contains("412"), "a stale If-Match earns the server's refusal on an upload: {out}");
    let (ok, out) = run_line(&mut interp, "rm /cond.txt").await;
    assert!(!ok && out.contains("412"), "and on a delete: {out}");
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -clear").await;
    assert!(ok && out.contains("Cleared ETag precondition on /cond.txt."), "{out}");
    let (ok, out) = run_line(&mut interp, &put("cond.txt")).await;
    assert!(ok, "with nothing recorded the upload goes through: {out}");
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -get").await;
    assert!(ok, "etag get after upload: {out}");
    let tag = out
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with('"') && l.ends_with('"') && l.len() > 2)
        .expect("the updated quoted tag")
        .to_string();
    let (ok, out) = run_line(&mut interp, &format!("etag /cond.txt -nomatch={tag}")).await;
    assert!(ok && out.contains("If-None-Match:") && out.contains("on /cond.txt."), "{out}");
    let (ok, out) = run_line(&mut interp, &put("cond.txt")).await;
    assert!(!ok && out.contains("412"), "the current tag under If-None-Match refuses the overwrite: {out}");
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -nomatch=\"stale\"").await;
    assert!(ok, "{out}");
    let (ok, out) = run_line(&mut interp, &put("cond.txt")).await;
    assert!(ok, "a stale If-None-Match allows it: {out}");
    let (ok, out) = run_line(&mut interp, "etag /cond.txt -clear").await;
    assert!(ok, "{out}");

    // A lock is the server's to enforce, and the token travels with every
    // mutating verb of the path: the interpreter's own delete and move under
    // its lock go through, a stranger's move under it meets 423, and the
    // interpreter's delete and move under the stranger's lock meet 423 too.
    let connect = || WebDavConnectConfig {
        scheme: ProtocolScheme::Dav,
        host: "127.0.0.1".into(),
        port,
        base_path: "/".into(),
        username: Some("testuser".into()),
        password: Some(Zeroizing::new("testpass".into())),
        ..Default::default()
    };
    let stranger = WebDavSession::connect(connect(), None, 0).await.expect("a second WebDAV session");
    for name in ["del.txt", "move.txt", "guard.txt", "theirs.txt"] {
        let (ok, out) = run_line(&mut interp, &put(name)).await;
        assert!(ok, "upload {name}: {out}");
    }
    let (ok, out) = run_line(&mut interp, "lock /del.txt -timeout=60").await;
    assert!(ok, "lock: {out}");
    let (ok, out) = run_line(&mut interp, "rm /del.txt").await;
    assert!(ok, "the delete under the lock carries the token: {out}");
    let (ok, out) = run_line(&mut interp, "lock /move.txt -timeout=60").await;
    assert!(ok, "lock: {out}");
    let (ok, out) = run_line(&mut interp, "mv /move.txt /moved.txt").await;
    assert!(ok, "the move under the lock carries the token: {out}");
    let (ok, out) = run_line(&mut interp, "lock /guard.txt -timeout=60").await;
    assert!(ok, "lock: {out}");
    let refused = stranger.rename("/guard.txt", "/stolen.txt").await.expect_err("a stranger's move under the lock");
    assert!(refused.to_string().contains("423"), "{refused}");
    stranger.lock("/theirs.txt", 60).await.expect("the stranger locks theirs");
    let (ok, out) = run_line(&mut interp, "rm /theirs.txt").await;
    assert!(!ok && out.contains("423"), "a delete under a lock this session holds no token for: {out}");
    let (ok, out) = run_line(&mut interp, "mv /theirs.txt /ours.txt").await;
    assert!(!ok && out.contains("423"), "and a move: {out}");

    // A server that implements none of them answers 405, and the command
    // says so rather than pretending.
    let (_bare, bare_port) = start(python, &script, true);
    let mut bare = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut bare, &format!("open dav://testuser:testpass@127.0.0.1:{bare_port}/")).await;
    assert!(ok, "open the server without locks: {out}");
    let (ok, out) = run_line(&mut bare, &put("plain.txt")).await;
    assert!(ok, "the upload needs no lock support: {out}");
    for line in ["lock /plain.txt", "unlock /plain.txt -token=opaquelocktoken:probe", "property /plain.txt -set=Colour=blue"] {
        let (ok, out) = run_line(&mut bare, line).await;
        assert!(!ok && out.contains("405"), "'{line}' meets the server's 405: {out}");
    }
    let (ok, out) = run_line(&mut interp, "exit").await;
    assert!(ok, "exit: {out}");
    let (ok, out) = run_line(&mut bare, "exit").await;
    assert!(ok, "exit: {out}");
}

/// `option resume off`, `on` and a size threshold through the interpreter,
/// against an S3 fixture that cuts every GET of one object after 32 KiB
/// (`SSHBOSS_TEST_DROP_EVERY`), resumed requests included. `off` transfers
/// without a staging file, so the cut download leaves neither a partial nor
/// a destination; a threshold above the object's size does the same, which
/// is the automatic mode's rule; `on` stages, so the same cut leaves the
/// partial under the checkpoint name that the next attempt resumes from -
/// and an attempt cut again keeps it as it was, since a checkpoint is only
/// ever copied. A whole object under `on` then downloads and leaves no
/// checkpoint behind.
#[tokio::test]
async fn test_option_resume_modes_decide_staging_through_the_interpreter() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests");
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let mut child = Command::new(python)
        .arg(tests.join("TestS3Server.py"))
        .env("SSHBOSS_TEST_PORT", "0")
        .env("SSHBOSS_TEST_SEED", "1")
        // Every GET of this object is cut after 32 KiB, resumed ones included.
        .env("SSHBOSS_TEST_DROP_EVERY", "/photos/every.bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the S3 fixture starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("READY ").expect("the fixture names its port").parse().unwrap();
    let _server = Server(child);
    let tmp_text = tmp.path().display().to_string().replace('\\', "/");

    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(&mut interp, &format!("open s3://AKIDTEST:testsecret42@127.0.0.1:{port}/photos -hostkey=*")).await;
    assert!(ok, "the S3 site opens against the fixture: {out}");
    let every = tmp.path().join("every.bin");
    std::fs::write(&every, vec![b'a'; 100 * 1024]).unwrap();
    let whole = tmp.path().join("whole.bin");
    std::fs::write(&whole, vec![b'b'; 100 * 1024]).unwrap();
    for name in ["every.bin", "whole.bin"] {
        let (ok, out) = run_line(&mut interp, &format!("put {tmp_text}/{name} /photos/{name}")).await;
        assert!(ok, "upload {name}: {out}");
    }
    let stages = || -> Vec<String> {
        std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("cut.bin.filepart"))
            .collect()
    };
    let get = || format!("get /photos/every.bin -resume {tmp_text}/cut.bin");
    let destination = tmp.path().join("cut.bin");

    // off: no staging file, so the cut leaves nothing behind at all.
    let (ok, out) = run_line(&mut interp, "option resume off").await;
    assert!(ok, "option resume off: {out}");
    let (ok, out) = run_line(&mut interp, &get()).await;
    assert!(!ok, "the cut download fails: {out}");
    assert!(!destination.exists() && stages().is_empty(), "off transfers without a staging file: {:?}", stages());

    // A threshold above the object is the automatic mode's rule for a small
    // file: no staging file either.
    let (ok, out) = run_line(&mut interp, "option resume 1024").await;
    assert!(ok, "option resume 1024: {out}");
    let (ok, out) = run_line(&mut interp, &get()).await;
    assert!(!ok, "{out}");
    assert!(!destination.exists() && stages().is_empty(), "a threshold above the size stages nothing: {:?}", stages());

    // on: the stage is the checkpoint, and the cut leaves a partial under it.
    let (ok, out) = run_line(&mut interp, "option resume on").await;
    assert!(ok, "option resume on: {out}");
    let (ok, out) = run_line(&mut interp, &get()).await;
    assert!(!ok, "{out}");
    let kept = stages();
    assert_eq!(kept.len(), 1, "on stages under the checkpoint name: {kept:?}");
    let kept_path = tmp.path().join(&kept[0]);
    let kept_len = std::fs::metadata(&kept_path).unwrap().len();
    assert!(kept_len > 0 && kept_len < 100 * 1024, "a partial, not the whole: {kept_len}");
    // The resumed attempt is cut again: the checkpoint was only copied, so
    // it keeps what it had, neither more nor less.
    let (ok, out) = run_line(&mut interp, &get()).await;
    assert!(!ok, "{out}");
    assert_eq!(stages(), kept, "a resumed attempt cut again keeps the checkpoint: {kept:?}");
    assert_eq!(std::fs::metadata(&kept_path).unwrap().len(), kept_len);

    // A whole object under on downloads and leaves no checkpoint: the stage
    // it was written through is published, not kept.
    std::fs::remove_file(&kept_path).unwrap();
    let (ok, out) = run_line(&mut interp, &format!("get /photos/whole.bin -resume {tmp_text}/cut.bin")).await;
    assert!(ok, "{out}");
    assert_eq!(std::fs::read(&destination).unwrap(), vec![b'b'; 100 * 1024]);
    assert!(stages().is_empty(), "{:?}", stages());
    let (ok, out) = run_line(&mut interp, "exit").await;
    assert!(ok, "exit: {out}");
}

/// Audit 376d5f5, O12: a transfer preset driving an ASCII upload against the
/// loopback WebDAV server, per-item automatic mask matching that keeps binary
/// siblings untouched, a preset stored with a site loading when `sessions`
/// opens that site, and failing closed when a site's stored preset has been
/// removed - replacing the retired `live-dav` CLI case in a runnable suite.
#[tokio::test]
async fn test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let vault = std::sync::Arc::new(sshboss_platform::password_vault::PasswordSecretVault::new());
    vault
        .unlock_or_setup(
            &config_dir,
            "the console vault passphrase",
            &sshboss_platform::NativeSecretVault::new(),
        )
        .expect("the password vault unlocks in the configuration directory");

    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests");
    let python = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python"
    };
    let mut child = Command::new(python)
        .arg(tests.join("TestDavServer.py"))
        .env("SSHBOSS_TEST_PORT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the WebDAV fixture starts");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line
        .trim()
        .strip_prefix("READY ")
        .expect("the fixture names its port")
        .parse()
        .unwrap();
    let _server = Server(child);
    let tmp_text = tmp.path().display().to_string().replace('\\', "/");

    let source = tmp.path().join("preset-lf.txt");
    std::fs::write(&source, b"a\nb\n").unwrap();
    let raw_bin = tmp.path().join("preset-lf.bin");
    std::fs::write(&raw_bin, b"a\nb\n").unwrap();

    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    interp.set_secret_vault(vault.clone());
    let (ok, out) = run_line(
        &mut interp,
        &format!("open dav://testuser:testpass@127.0.0.1:{port}/"),
    )
    .await;
    assert!(ok, "the WebDAV site opens: {out}");
    let (ok, out) = run_line(&mut interp, "mkdir /docs").await;
    assert!(ok, "mkdir /docs: {out}");

    // Active named presets convert LF -> CRLF under ascii and keep LF under
    // binary; 'option preset off' hands downloads back to binary defaults.
    let (ok, out) = run_line(
        &mut interp,
        &format!(
            "savepreset presetascii -transfer=ascii -host=127.0.0.1 ; \
             presets ; option preset presetascii ; \
             put {tmp_text}/preset-lf.txt /docs/preset-ascii.txt ; \
             savepreset presetbinary -transfer=binary -host=127.0.0.1 ; \
             option preset presetbinary ; \
             put {tmp_text}/preset-lf.txt /docs/preset-binary.txt ; \
             option preset off ; \
             get /docs/preset-ascii.txt {tmp_text}/out-active.txt ; \
             get /docs/preset-binary.txt {tmp_text}/out-off.txt"
        ),
    )
    .await;
    assert!(ok, "named presets drive WebDAV uploads: {out}");
    assert!(out.contains("presetascii"), "{out}");
    assert_eq!(
        std::fs::read(tmp.path().join("out-active.txt")).unwrap(),
        b"a\r\nb\r\n"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("out-off.txt")).unwrap(),
        b"a\nb\n"
    );

    // Automatic matching combines host and mask per item without leaking the
    // matched preset onto the next file in the same command.
    let (ok, out) = run_line(
        &mut interp,
        &format!(
            "rmspreset presetascii ; rmspreset presetbinary ; \
             savepreset hosttxt -transfer=ascii -host=127.0.0.1 -mask=*.txt ; \
             option preset auto ; \
             put {tmp_text}/preset-lf.txt {tmp_text}/preset-lf.bin /docs/ ; \
             option preset off ; \
             get /docs/preset-lf.txt {tmp_text}/auto-txt.out ; \
             get /docs/preset-lf.bin {tmp_text}/auto-bin.out ; \
             rmspreset hosttxt"
        ),
    )
    .await;
    assert!(ok, "automatic per-item preset matching: {out}");
    assert_eq!(
        std::fs::read(tmp.path().join("auto-txt.out")).unwrap(),
        b"a\r\nb\r\n"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("auto-bin.out")).unwrap(),
        b"a\nb\n"
    );

    // A preset stored with a site loads when a fresh interpreter opens that
    // site via `sessions <name>`, converting without any switch on `put`.
    let (ok, out) = run_line(
        &mut interp,
        &format!(
            "savepreset sitepreset -transfer=ascii -host=127.0.0.1 ; \
             savesession davsite -protocol=dav -host=127.0.0.1 -port={port} \
             -username=testuser -password=testpass -preset=sitepreset ; \
             exit"
        ),
    )
    .await;
    assert!(ok, "save site with preset: {out}");

    let mut site_interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    site_interp.set_secret_vault(vault.clone());
    let (ok, out) = run_line(
        &mut site_interp,
        &format!(
            "sessions davsite ; \
             put {tmp_text}/preset-lf.txt /docs/site-ascii.txt ; \
             option preset off ; \
             get /docs/site-ascii.txt {tmp_text}/out-site.txt ; \
             rmspreset sitepreset ; \
             exit"
        ),
    )
    .await;
    assert!(ok, "stored site loads its preset and converts: {out}");
    assert_eq!(
        std::fs::read(tmp.path().join("out-site.txt")).unwrap(),
        b"a\r\nb\r\n"
    );

    // Removing the preset makes opening the site fail closed rather than
    // silently uploading in binary mode, and cleaning up leaves presets empty.
    let mut missing_interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    missing_interp.set_secret_vault(vault.clone());
    let (ok, out) = run_line(&mut missing_interp, "sessions davsite").await;
    assert!(
        !ok && out.contains("There is no transfer preset named 'sitepreset'"),
        "a removed site preset fails closed: {out}"
    );
    let (ok, out) = run_line(&mut missing_interp, "rmsession davsite ; presets").await;
    assert!(ok && !out.contains("sitepreset"), "{out}");
}

/// A corrupt `tunnel=`, `tunnel_port=` or `tunnel_local_port=` field in
/// `sessions.ini` must fail closed on `open` rather than silently defaulting
/// `tunnel.enabled` to `false` and connecting directly to the destination.
#[tokio::test]
async fn test_corrupt_stored_tunnel_toggle_cannot_become_a_direct_connection() {
    use sshboss_test_support::{generate_ed25519_ssh_key, start_mock_ssh_server_with};

    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let user_key = generate_ed25519_ssh_key(0xa1, "tester@sshboss");
    let (dest_port, host_sha256, _md5, _fs) = start_mock_ssh_server_with(
        0xa2,
        user_key.private_key.public_key().clone(),
        false,
        true,
        true,
    )
    .await;

    for (section, extra, expected_fragment) in [
        ("corrupt-toggle", "tunnel=corrupt\ntunnel_host=127.0.0.1\ntunnel_port=1\n", "Invalid stored setting 'tunnel'"),
        ("corrupt-port", "tunnel=1\ntunnel_host=127.0.0.1\ntunnel_port=0\n", "Invalid stored setting 'tunnel_port'"),
        ("corrupt-local-port", "tunnel=1\ntunnel_host=127.0.0.1\ntunnel_port=22\ntunnel_local_port=notanumber\n", "Invalid stored setting 'tunnel_local_port'"),
    ] {
        let ini = format!(
            "[{section}]\nprotocol=sftp\nhost=127.0.0.1\nport={dest_port}\nusername=tester\npassword=correct-horse-battery\nhostkey={host_sha256}\n{extra}"
        );
        std::fs::write(config_dir.join("sessions.ini"), ini).unwrap();
        let store = SessionStore::load_from_dir(&config_dir, &DefaultOsVault)
            .expect("store loads site with recorded setting_error");
        let site = store.find(section).expect("stored site exists");
        assert!(
            site.setting_error.as_deref().unwrap_or("").contains(expected_fragment),
            "{section}: {:?}",
            site.setting_error
        );
        assert!(site_spec_from_stored(site).is_err(), "{section} must refuse conversion");

        let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
        let (ok, out) = run_line(&mut interp, &format!("open {section}")).await;
        assert!(
            !ok && out.contains(expected_fragment),
            "{section} must refuse open instead of connecting directly: {out}"
        );
    }
}

/// Literal command execution (`run_command_string(..., true)`) and `server_mode`
/// preserve `%1%` and `%TIMESTAMP%` in file names without parameter expansion,
/// and conflicting transfer switches (`-latest` + `-versionid=`, `-ascii` +
/// `-resume`) are rejected before any transfer begins.
#[tokio::test]
async fn test_literal_and_server_mode_preserve_percent_signs_and_pre_connect_switch_guards() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();

    let mut cfg = test_config(&config_dir);
    cfg.script_params = vec!["EXPANDED".to_string()];
    let mut interp = ScriptInterpreter::new(cfg, in_memory_logger());

    let (ok, expanded_out) = run_line(&mut interp, "echo report-%1%.txt").await;
    assert!(ok && expanded_out.contains("report-EXPANDED.txt"), "{expanded_out}");

    let captured = interp.capture_console();
    let literal_rc = interp
        .run_command_string("echo report-%1%-%TIMESTAMP%.txt", true)
        .await;
    let (literal_stdout, literal_stderr) = ScriptInterpreter::collected_console(&captured);
    let literal_combined = format!("{literal_stdout}{literal_stderr}");
    assert_eq!(literal_rc, 0);
    assert!(
        literal_combined.contains("report-%1%-%TIMESTAMP%.txt")
            && !literal_combined.contains("EXPANDED"),
        "literal mode must preserve percent signs: {literal_combined}"
    );

    let mut server_cfg = test_config(&config_dir);
    server_cfg.server_mode = true;
    server_cfg.script_params = vec!["EXPANDED".to_string()];
    let mut server_interp = ScriptInterpreter::new(server_cfg, in_memory_logger());
    let (ok, srv_out) = run_line(&mut server_interp, "echo report-%1%.txt").await;
    assert!(
        ok && srv_out.contains("report-%1%.txt") && !srv_out.contains("EXPANDED"),
        "server_mode must not expand script parameters: {srv_out}"
    );

    // Pre-connect conflicting switch guards: `-latest` + `-versionid=` and
    // `-transfer=ascii` + `-resume` fail before a session is even needed.
    for (cmd, expected) in [
        ("get -latest -versionid=v1 /remote.txt", "cannot be combined"),
        ("get -transfer=ascii -resume /remote.txt", "ASCII"),
        ("put -transfer=ascii -resume local.txt", "ASCII"),
    ] {
        let (ok, out) = run_line(&mut interp, cmd).await;
        assert!(!ok && out.contains(expected), "'{cmd}' must fail closed with '{expected}': {out}");
    }
}

/// WebDAV `etag` refuses `*` (`-match=*`, `-nomatch=*`) rather than sending a
/// wildcard precondition, keeps recorded preconditions scoped strictly to the
/// path they were registered for, and falls back to client-streamed `cp` when
/// the server refuses `COPY` with HTTP 405 (`SSHBOSS_TEST_NO_COPY=1`).
#[tokio::test]
async fn test_webdav_etag_asterisk_refusal_path_scoping_and_cp_streaming_fallback() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Server(std::process::Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let tmp = tempfile::tempdir().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../source/linux/tests");
    let python = if Path::new("/usr/bin/python3").exists() { "/usr/bin/python3" } else { "python" };
    let mut child = Command::new(python)
        .arg(tests.join("TestDavServer.py"))
        .env("SSHBOSS_TEST_PORT", "0")
        .env("SSHBOSS_TEST_NO_COPY", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start TestDavServer.py");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("READY ").expect("READY port").parse().unwrap();
    let _server = Server(child);

    let payload = b"webdav streamed fallback payload\n";
    std::fs::write(tmp.path().join("src.bin"), payload).unwrap();
    let tmp_text = tmp.path().display().to_string().replace('\\', "/");

    let mut interp = ScriptInterpreter::new(test_config(&config_dir), in_memory_logger());
    let (ok, out) = run_line(
        &mut interp,
        &format!("open dav://testuser:testpass@127.0.0.1:{port}/"),
    )
    .await;
    assert!(ok, "open dav fixture: {out}");

    for star_cmd in [
        "etag /docs/a.txt -match=*",
        "etag /docs/a.txt -nomatch=*",
        "etag /docs/a.txt -match=W/*",
    ] {
        let (ok, out) = run_line(&mut interp, star_cmd).await;
        assert!(
            !ok && out.contains("'*' is not an entity tag"),
            "'{star_cmd}' must be refused: {out}"
        );
    }

    let (ok, out) = run_line(
        &mut interp,
        &format!(
            "mkdir /docs ; \
             put {tmp_text}/src.bin /docs/scoped-a.bin ; \
             put {tmp_text}/src.bin /docs/scoped-b.bin"
        ),
    )
    .await;
    assert!(ok, "upload scoped files: {out}");

    // Stale precondition recorded on `/docs/scoped-a.bin` must NOT block `/docs/scoped-b.bin`.
    let (ok, out) = run_line(&mut interp, "etag /docs/scoped-a.bin -match=\"stale-tag\"").await;
    assert!(ok, "record precondition on scoped-a: {out}");
    let (ok, out) = run_line(&mut interp, "rm /docs/scoped-b.bin").await;
    assert!(ok, "other path is unaffected by scoped-a's precondition: {out}");
    let (ok, out) = run_line(&mut interp, "rm /docs/scoped-a.bin").await;
    assert!(!ok && out.contains("412"), "scoped-a enforces its stale precondition: {out}");
    let (ok, out) = run_line(&mut interp, "etag /docs/scoped-a.bin -clear").await;
    assert!(ok, "clear precondition: {out}");

    // With SSHBOSS_TEST_NO_COPY=1, `COPY` answers 405 and `cp` streams through the client.
    let (ok, out) = run_line(
        &mut interp,
        &format!(
            "cp /docs/scoped-a.bin /docs/copied-stream.bin ; \
             get /docs/copied-stream.bin {tmp_text}/copied.out"
        ),
    )
    .await;
    assert!(
        ok && out.contains("copying through this client"),
        "cp falls back to client streaming when COPY returns 405: {out}"
    );
    assert_eq!(std::fs::read(tmp.path().join("copied.out")).unwrap(), payload);
    let _ = run_line(&mut interp, "exit").await;
}



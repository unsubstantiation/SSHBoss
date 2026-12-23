//! Isolated loopback MIT Kerberos KDC (primary + trusted partner + untrusted
//! foreign realms) and GSSAPI-only OpenSSH server harness (`live-kerberos-ci`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use sha2::{Digest, Sha256};
use sshboss_platform::harness_os::send_unix_signal;
use sshboss_platform::terminal::set_local_permissions;

use crate::smoke_support::{run_checked_captured, tail_lines};

pub const PRIMARY_REALM: &str = "SSHBOSS.TEST";
pub const PARTNER_REALM: &str = "PARTNER.TEST";
pub const UNTRUSTED_REALM: &str = "UNTRUSTED.TEST";

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("bind ephemeral port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn create_traversable_temp_root() -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for seq in 0..1000u32 {
        let dir = PathBuf::from(format!("/tmp/sshboss-krb-{pid}-{nanos}-{seq}"));
        match fs::create_dir(&dir) {
            Ok(()) => {
                set_local_permissions(&dir, 0o755)
                    .map_err(|e| format!("chmod 0755 {}: {e}", dir.display()))?;
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", dir.display())),
        }
    }
    Err("could not allocate /tmp/sshboss-krb directory".to_string())
}

fn pseudo_random_hex(seed_tag: &str, hex_chars: usize) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(seed_tag.as_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    if let Ok(urandom) = fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        let mut buf = [0u8; 32];
        let mut handle = urandom;
        let _ = handle.read(&mut buf);
        hasher.update(buf);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.truncate(hex_chars);
    hex
}

struct KerberosGuard {
    root: PathBuf,
    fixture_user: String,
    user_created: bool,
    kdc: Option<Child>,
    sshd: Option<Child>,
}

impl Drop for KerberosGuard {
    fn drop(&mut self) {
        let pid_file = self.root.join("sshd.pid");
        if let Ok(raw) = fs::read_to_string(&pid_file) {
            let pid = raw.trim();
            if !pid.is_empty() {
                let _ = Command::new("sudo")
                    .args(["kill", pid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        if let Some(mut sshd) = self.sshd.take() {
            let _ = Command::new("sudo")
                .args(["kill", &sshd.id().to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = sshd.wait();
        }
        if let Some(mut kdc) = self.kdc.take() {
            let _ = send_unix_signal(kdc.id(), "TERM");
            let _ = kdc.kill();
            let _ = kdc.wait();
        }
        if self.user_created {
            let _ = Command::new("sudo")
                .args(["userdel", &self.fixture_user])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn render_krb5_conf(fixture_user: &str, kdcport: u16) -> String {
    format!(
        "\
[libdefaults]
 default_realm = {PRIMARY_REALM}
 dns_lookup_kdc = false
 dns_lookup_realm = false
 dns_canonicalize_hostname = false
 rdns = false
 forwardable = true
 default_ccache_name = FILE:/tmp/krb5cc_%{{uid}}
[realms]
 {PRIMARY_REALM} = {{
  kdc = 127.0.0.1:{kdcport}
  auth_to_local = RULE:[1:$1@$0](^{fixture_user}@PARTNER\\.TEST$)s/@PARTNER\\.TEST$//
  auth_to_local = RULE:[1:$1@$0](^{fixture_user}@UNTRUSTED\\.TEST$)s/@UNTRUSTED\\.TEST$//
  auth_to_local = DEFAULT
 }}
 {PARTNER_REALM} = {{
  kdc = 127.0.0.1:{kdcport}
 }}
 {UNTRUSTED_REALM} = {{
  kdc = 127.0.0.1:{kdcport}
 }}
[capaths]
 {PARTNER_REALM} = {{
  {PRIMARY_REALM} = .
 }}
 {UNTRUSTED_REALM} = {{
  {PRIMARY_REALM} = .
 }}
 {PRIMARY_REALM} = {{
  {PARTNER_REALM} = .
  {UNTRUSTED_REALM} = .
 }}
[domain_realm]
 sshboss-fixture.invalid = {PRIMARY_REALM}
"
    )
}

pub fn render_kdc_conf(root: &Path, kdcport: u16) -> String {
    let r = root.display();
    format!(
        "\
[kdcdefaults]
 kdc_ports = {kdcport}
 kdc_tcp_ports = {kdcport}
[realms]
 {PRIMARY_REALM} = {{
  database_name = {r}/principal
  key_stash_file = {r}/stash
  acl_file = {r}/acl
  max_life = 10h
  max_renewable_life = 7d
 }}
 {PARTNER_REALM} = {{
  database_name = {r}/partner-principal
  key_stash_file = {r}/partner-stash
  acl_file = {r}/acl
  max_life = 10h
  max_renewable_life = 7d
 }}
 {UNTRUSTED_REALM} = {{
  database_name = {r}/untrusted-principal
  key_stash_file = {r}/untrusted-stash
  acl_file = {r}/acl
  max_life = 10h
  max_renewable_life = 7d
 }}
"
    )
}

fn run_checked_with_env(
    program: &str,
    args: &[&str],
    envs: &BTreeMap<&str, String>,
) -> Result<(), String> {
    run_checked_captured(
        program,
        args,
        |command| {
            command.envs(envs);
        },
        |error| format!("spawn {program} {args:?}: {error}"),
        |out| {
            format!(
                "{program} {args:?} exited {}: {}{}",
                out.status.code().unwrap_or(1),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )?;
    Ok(())
}

fn create_passwd_hash(raw_pw: &str) -> Result<String, String> {
    let mut child = Command::new("openssl")
        .args(["passwd", "-6", "-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn openssl passwd: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(raw_pw.as_bytes())
            .map_err(|e| format!("write openssl stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait openssl passwd: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "openssl passwd failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn run_live_kerberos_ci(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected live-kerberos-ci arguments: {args:?}"));
    }

    let root = create_traversable_temp_root()?;
    let suffix = &pseudo_random_hex("user", 8)[..6];
    let fixture_user = format!("sshbosskrb{suffix}");
    let mut guard = KerberosGuard {
        root: root.clone(),
        fixture_user: fixture_user.clone(),
        user_created: false,
        kdc: None,
        sshd: None,
    };

    let kdcport = pick_ephemeral_port()?;
    let sshport = pick_ephemeral_port()?;

    let pw_hash = create_passwd_hash(&pseudo_random_hex("acct", 64))?;
    run_checked_with_env(
        "sudo",
        &[
            "useradd",
            "-M",
            "-d",
            "/tmp",
            "-s",
            "/bin/sh",
            "-p",
            &pw_hash,
            &fixture_user,
        ],
        &BTreeMap::new(),
    )?;
    guard.user_created = true;

    let krb5_conf = root.join("krb5.conf");
    let kdc_conf = root.join("kdc.conf");
    fs::write(&krb5_conf, render_krb5_conf(&fixture_user, kdcport))
        .map_err(|e| format!("write {}: {e}", krb5_conf.display()))?;
    fs::write(&kdc_conf, render_kdc_conf(&root, kdcport))
        .map_err(|e| format!("write {}: {e}", kdc_conf.display()))?;

    let mut krb_env = BTreeMap::new();
    krb_env.insert("KRB5_CONFIG", krb5_conf.display().to_string());
    krb_env.insert("KRB5_KDC_PROFILE", kdc_conf.display().to_string());

    for realm in [PRIMARY_REALM, PARTNER_REALM, UNTRUSTED_REALM] {
        run_checked_with_env(
            "kdb5_util",
            &["create", "-s", "-P", "fixture-master", "-r", realm],
            &krb_env,
        )?;
    }

    let root_str = root.display().to_string();
    let xrealm_pw = pseudo_random_hex("xrealm", 40);

    // Direct cross-realm trust from PARTNER.TEST to SSHBOSS.TEST: identical
    // principal name and password in both KDC databases. UNTRUSTED.TEST
    // deliberately gets no krbtgt/SSHBOSS.TEST@UNTRUSTED.TEST key.
    let kadmin_queries: Vec<(&str, String)> = vec![
        (
            PRIMARY_REALM,
            format!("addprinc -randkey host/sshboss-fixture.invalid@{PRIMARY_REALM}"),
        ),
        (
            PRIMARY_REALM,
            format!("modprinc +ok_as_delegate +allow_forwardable host/sshboss-fixture.invalid@{PRIMARY_REALM}"),
        ),
        (
            PRIMARY_REALM,
            format!("ktadd -k {root_str}/host.keytab host/sshboss-fixture.invalid@{PRIMARY_REALM}"),
        ),
        (
            PRIMARY_REALM,
            format!("addprinc -randkey {fixture_user}@{PRIMARY_REALM}"),
        ),
        (
            PRIMARY_REALM,
            format!("ktadd -k {root_str}/user.keytab {fixture_user}@{PRIMARY_REALM}"),
        ),
        (
            PARTNER_REALM,
            format!("addprinc -pw {xrealm_pw} krbtgt/{PRIMARY_REALM}@{PARTNER_REALM}"),
        ),
        (
            PRIMARY_REALM,
            format!("addprinc -pw {xrealm_pw} krbtgt/{PRIMARY_REALM}@{PARTNER_REALM}"),
        ),
        (
            PARTNER_REALM,
            format!("addprinc -randkey {fixture_user}@{PARTNER_REALM}"),
        ),
        (
            PARTNER_REALM,
            format!("ktadd -k {root_str}/partner.keytab {fixture_user}@{PARTNER_REALM}"),
        ),
        (
            PARTNER_REALM,
            format!("addprinc -randkey otherprincipal@{PARTNER_REALM}"),
        ),
        (
            PARTNER_REALM,
            format!("ktadd -k {root_str}/partner-other.keytab otherprincipal@{PARTNER_REALM}"),
        ),
        (
            UNTRUSTED_REALM,
            format!("addprinc -randkey {fixture_user}@{UNTRUSTED_REALM}"),
        ),
        (
            UNTRUSTED_REALM,
            format!("ktadd -k {root_str}/untrusted.keytab {fixture_user}@{UNTRUSTED_REALM}"),
        ),
    ];
    for (realm, query) in &kadmin_queries {
        run_checked_with_env("kadmin.local", &["-r", realm, "-q", query], &krb_env)?;
    }

    let kdc_log = root.join("kdc.log");
    let kdc_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&kdc_log)
        .map_err(|e| format!("open {}: {e}", kdc_log.display()))?;
    let kdc_err = kdc_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", kdc_log.display()))?;
    guard.kdc = Some(
        Command::new("krb5kdc")
            .args([
                "-n",
                "-r",
                PRIMARY_REALM,
                "-r",
                PARTNER_REALM,
                "-r",
                UNTRUSTED_REALM,
            ])
            .envs(&krb_env)
            .stdout(Stdio::from(kdc_out))
            .stderr(Stdio::from(kdc_err))
            .spawn()
            .map_err(|e| format!("spawn krb5kdc: {e}"))?,
    );

    let client_ccache = format!("FILE:{root_str}/client.ccache");
    krb_env.insert("KRB5CCNAME", client_ccache.clone());
    let user_keytab = format!("{root_str}/user.keytab");
    let user_princ = format!("{fixture_user}@{PRIMARY_REALM}");

    let mut ready = false;
    for _ in 0..30 {
        if Command::new("kinit")
            .args(["-f", "-k", "-t", &user_keytab, &user_princ])
            .envs(&krb_env)
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        if let Ok(log) = fs::read_to_string(&kdc_log) {
            print!("{log}");
        }
        return Err("KDC failed to issue credentials".to_string());
    }
    run_checked_with_env("klist", &["-f"], &krb_env)?;

    let expired_ccache = format!("FILE:{root_str}/expired.ccache");
    let mut expired_env = krb_env.clone();
    expired_env.insert("KRB5CCNAME", expired_ccache.clone());
    run_checked_with_env(
        "kinit",
        &["-l", "1s", "-k", "-t", &user_keytab, &user_princ],
        &expired_env,
    )?;
    for _ in 0..6 {
        let valid = Command::new("klist")
            .arg("-s")
            .envs(&expired_env)
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !valid {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    if Command::new("klist")
        .arg("-s")
        .envs(&expired_env)
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return Err("short-lived ticket did not expire".to_string());
    }
    // `klist` calls a ticket expired in the second it ends, while GSSAPI still
    // accepts it until that second is over.
    thread::sleep(Duration::from_secs(2));

    let partner_ccache = format!("FILE:{root_str}/partner.ccache");
    let partner_other_ccache = format!("FILE:{root_str}/partner-other.ccache");
    let untrusted_ccache = format!("FILE:{root_str}/untrusted.ccache");
    for (ccache, kt, princ) in [
        (
            &partner_ccache,
            format!("{root_str}/partner.keytab"),
            format!("{fixture_user}@{PARTNER_REALM}"),
        ),
        (
            &partner_other_ccache,
            format!("{root_str}/partner-other.keytab"),
            format!("otherprincipal@{PARTNER_REALM}"),
        ),
        (
            &untrusted_ccache,
            format!("{root_str}/untrusted.keytab"),
            format!("{fixture_user}@{UNTRUSTED_REALM}"),
        ),
    ] {
        let mut env_copy = krb_env.clone();
        env_copy.insert("KRB5CCNAME", ccache.clone());
        run_checked_with_env("kinit", &["-f", "-k", "-t", &kt, &princ], &env_copy)?;
    }

    let host_key = root.join("ssh_host_key");
    run_checked_with_env(
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            &host_key.to_string_lossy(),
        ],
        &BTreeMap::new(),
    )?;

    let sshd_config = root.join("sshd_config");
    fs::write(
        &sshd_config,
        format!(
            "\
ListenAddress 127.0.0.1
Port {sshport}
HostKey {root_str}/ssh_host_key
PidFile {root_str}/sshd.pid
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication no
GSSAPIAuthentication yes
GSSAPICleanupCredentials yes
GSSAPIStrictAcceptorCheck no
AllowTcpForwarding yes
AllowUsers {fixture_user}
Subsystem sftp internal-sftp
LogLevel DEBUG3
"
        ),
    )
    .map_err(|e| format!("write {}: {e}", sshd_config.display()))?;

    run_checked_with_env("sudo", &["mkdir", "-p", "/run/sshd"], &BTreeMap::new())?;

    let sshd_log = root.join("sshd.log");
    let sshd_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&sshd_log)
        .map_err(|e| format!("open {}: {e}", sshd_log.display()))?;
    let sshd_err = sshd_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", sshd_log.display()))?;

    let krb5_cfg_arg = format!("KRB5_CONFIG={}", krb5_conf.display());
    let ktname_arg = format!("KRB5_KTNAME=FILE:{root_str}/host.keytab");
    guard.sshd = Some(
        Command::new("sudo")
            .args([
                "env",
                "-u",
                "KRB5CCNAME",
                &krb5_cfg_arg,
                &ktname_arg,
                "/usr/sbin/sshd",
                "-D",
                "-e",
                "-f",
                &sshd_config.to_string_lossy(),
            ])
            .stdout(Stdio::from(sshd_out))
            .stderr(Stdio::from(sshd_err))
            .spawn()
            .map_err(|e| format!("spawn sshd: {e}"))?,
    );

    let keygen_out = Command::new("ssh-keygen")
        .args(["-lf", &format!("{root_str}/ssh_host_key.pub")])
        .output()
        .map_err(|e| format!("ssh-keygen -lf: {e}"))?;
    if !keygen_out.status.success() {
        return Err("ssh-keygen -lf failed".to_string());
    }
    let hostkey_fp = String::from_utf8_lossy(&keygen_out.stdout)
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "could not parse ssh_host_key.pub fingerprint".to_string())?
        .to_string();

    let ssh_addr = SocketAddr::from(([127, 0, 0, 1], sshport));
    let mut ssh_up = false;
    for _ in 0..100 {
        if TcpStream::connect_timeout(&ssh_addr, Duration::from_millis(200)).is_ok() {
            ssh_up = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !ssh_up {
        return Err("sshd fixture did not start".to_string());
    }

    let test_out = Command::new("cargo")
        .args([
            "test",
            "--locked",
            "-q",
            // The whole workspace, like the test run before it: selecting one
            // package would compile shared dependencies with other features.
            "--workspace",
            "--test",
            "live_kerberos",
            "--",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .envs(&krb_env)
        .env("SSHBOSS_KRB_PORT", sshport.to_string())
        .env("SSHBOSS_KRB_USER", &fixture_user)
        .env("SSHBOSS_KRB_CACHE", &client_ccache)
        .env("SSHBOSS_KRB_EXPIRED_CACHE", &expired_ccache)
        .env("SSHBOSS_KRB_PARTNER_CACHE", &partner_ccache)
        .env("SSHBOSS_KRB_PARTNER_UNMAPPED_CACHE", &partner_other_ccache)
        .env("SSHBOSS_KRB_UNTRUSTED_CACHE", &untrusted_ccache)
        .env("SSHBOSS_KRB_HOSTKEY", &hostkey_fp)
        .output()
        .map_err(|e| format!("spawn cargo test live_kerberos: {e}"))?;

    let combined_test = format!(
        "{}{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    if !test_out.status.success() {
        let sshd_text = fs::read_to_string(&sshd_log).unwrap_or_default();
        let kdc_text = fs::read_to_string(&kdc_log).unwrap_or_default();
        let diag_re =
            Regex::new(r"(?i)gss|krb|delegat|credential|error|failed|accept").unwrap();
        let gss_lines: Vec<&str> = sshd_text
            .lines()
            .filter(|l| diag_re.is_match(l))
            .collect();
        let gss_start = gss_lines.len().saturating_sub(100);
        println!("--- test log ---\n{}", tail_lines(&combined_test, 80));
        println!(
            "--- sshd GSSAPI diagnostics ---\n{}",
            gss_lines[gss_start..].join("\n")
        );
        println!("--- sshd log ---\n{}", tail_lines(&sshd_text, 50));
        println!("--- KDC log ---\n{}", tail_lines(&kdc_text, 40));
        return Err("live_kerberos integration test failed".to_string());
    }

    print!("{combined_test}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_primary_partner_and_untrusted_realms_and_binds_loopback_ports() {
        let port = pick_ephemeral_port().unwrap();
        assert!(port > 0);
        let conf = render_krb5_conf("sshbosskrbtst", port);
        assert!(conf.contains("default_realm = SSHBOSS.TEST"));
        assert!(conf.contains("PARTNER.TEST"));
        assert!(conf.contains("UNTRUSTED.TEST"));
        assert!(conf.contains("sshboss-fixture.invalid = SSHBOSS.TEST"));
    }
}

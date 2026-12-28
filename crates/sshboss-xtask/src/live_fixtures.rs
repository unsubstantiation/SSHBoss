//! Package installation and account provisioning for the live X2Go/KDrive and
//! RDP lanes. The fixtures are disposable: their accounts and passwords are not
//! secrets, and every listener is bound to loopback.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::smoke_support::run_checked_captured;

const FIXTURE_PASSWORD: &str = "fixture-password";
const UBUNTU_SOURCES: &str = "/etc/apt/sources.list.d/ubuntu.sources";
const POLICY_RC_D: &str = "/usr/sbin/policy-rc.d";
const MAN_DB_AUTO_UPDATE: &str = "/var/lib/man-db/auto-update";
const SSH_HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";

// pkg-config and libasound2-dev are not KDrive packages: the live_x2go test
// binary links sshboss-proto, whose rdp-backends feature pulls CPAL and
// alsa-sys, and that build script probes pkg-config for the ALSA headers. They
// ride this install because its index update and bounded retry already ran;
// without them the exercise step cannot compile the test at all.
const KDRIVE_SERVER_PACKAGES: &[&str] = &[
    "pkg-config",
    "libasound2-dev",
    "x2goserver",
    "x2goserver-xsession",
    "x2goserver-x2gokdrive",
    "xserver-x2gokdrive",
    "dbus-x11",
    "openssh-server",
    "xterm",
    "xdotool",
    "x11-xkb-utils",
    "xkb-data",
    "xfonts-base",
];
const KDRIVE_DESKTOP_PACKAGES: &[&str] = &[
    "xfce4",
    "xfce4-session",
    "xfwm4",
    "xfce4-panel",
    "xfdesktop4",
    "xfce4-settings",
    "x11-xserver-utils",
];

const RDP_SERVER_EXTENSIONS: &str = "\
subjectAltName=IP:127.0.0.1
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
";

/// xrdp starts the session through this file, so it stays a shell script.
/// `live_rdp` waits for `ready` plus a frame before typing; the service
/// viewer waits for `ready` the same way.
///
/// The focus step retries and then keeps re-asserting focus for the whole
/// session: the one-shot `timeout 20s xdotool search --sync ...
/// windowfocus --sync` left `ready` untouched whenever the window or its
/// focus lagged the single attempt (run 51985718373), and a frame can
/// arrive before the window is focused at all, which sends a client's
/// first keys nowhere (run 51996997999, service viewer). Each attempt
/// logs to `focus.log`.
///
/// State is per-session: the script clears `ready` and removes `result`
/// first, and the fixture sets sesman's KillDisconnected so every
/// connection starts a fresh session here. Without that, a reused
/// session's stale `ready` would satisfy a later client's wait early,
/// and its `result` would still hold the previous phase's input.
const RDP_XSESSION: &str = r#"#!/bin/sh
rm -f /tmp/sshboss-live-rdp/ready
rm -f /tmp/sshboss-live-rdp/result
openbox >/tmp/sshboss-live-rdp/window-manager.log 2>&1 &
xterm -title SSHBossRdpInput -e sh -c 'while IFS= read -r line; do printf %s "$line" >> /tmp/sshboss-live-rdp/result; done' >/tmp/sshboss-live-rdp/xterm.log 2>&1 &
xterm_pid=$!
( while kill -0 "$xterm_pid" 2>/dev/null; do
    if timeout 5 xdotool search --onlyvisible --name '^SSHBossRdpInput$' windowfocus --sync 2>>/tmp/sshboss-live-rdp/focus.log && timeout 5 xdotool search --onlyvisible --name '^SSHBossRdpInput$' windowactivate --sync 2>>/tmp/sshboss-live-rdp/focus.log; then
      touch /tmp/sshboss-live-rdp/ready
    fi
    xdotool mousemove 400 300 2>>/tmp/sshboss-live-rdp/focus.log || true
    sleep 1
  done ) &
wait
"#;

/// Runs `argv` with inherited output. Nothing is captured: `sshd` daemonizes
/// and would hold a pipe open after its parent has exited.
fn run(argv: &[&str]) -> Result<(), String> {
    let status = Command::new(argv[0])
        .args(&argv[1..])
        .status()
        .map_err(|e| format!("spawn {}: {e}", argv[0]))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} failed: {status}", argv.join(" ")))
    }
}

/// Runs a step whose failure is expected on some runner images.
fn run_optional(argv: &[&str]) {
    let _ = Command::new(argv[0])
        .args(&argv[1..])
        .stderr(Stdio::null())
        .status();
}

fn run_with_input(argv: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", argv[0]))?;
    // Taking the handle closes it after the write, which ends the child's input.
    let written = child
        .stdin
        .take()
        .ok_or_else(|| format!("{} has no stdin", argv[0]))?
        .write_all(input.as_bytes());
    let status = child
        .wait()
        .map_err(|e| format!("wait {}: {e}", argv[0]))?;
    if !status.success() {
        return Err(format!("{} failed: {status}", argv.join(" ")));
    }
    written.map_err(|e| format!("write to {}: {e}", argv.join(" ")))
}

/// Runs `attempt` at most twice: a mirror that refused once is not a verdict on
/// the fixture. Each attempt carries its own `timeout`, so a hang in the first
/// leaves the second its turn inside the step's ceiling.
fn with_one_retry(
    label: &str,
    refusal: &str,
    mut attempt: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    println!("attempt 1: {label}");
    let Err(error) = attempt() else {
        return Ok(());
    };
    eprintln!("{error}");
    println!("::notice::{refusal} on attempt 1; retrying");
    println!("attempt 2: {label}");
    attempt()
}

fn update_apt() -> Result<(), String> {
    run_optional(&[
        "sudo", "systemctl", "stop", "--no-block", "apt-daily.timer", "apt-daily-upgrade.timer",
    ]);
    run_optional(&[
        "sudo", "systemctl", "kill", "--kill-who=all", "apt-daily.service",
        "apt-daily-upgrade.service", "unattended-upgrades.service",
    ]);
    run_optional(&[
        "sudo", "systemctl", "stop", "apt-daily.service", "apt-daily-upgrade.service",
        "unattended-upgrades.service",
    ]);
    run(&["sudo", "rm", "-f", MAN_DB_AUTO_UPDATE])?;
    // Keeps packages from starting their services before provisioning.
    run_with_input(&["sudo", "tee", POLICY_RC_D], "#!/bin/sh\nexit 101\n")?;
    run(&["sudo", "chmod", "0755", POLICY_RC_D])?;
    run_optional(&[
        "sudo", "find", "/etc/apt/sources.list.d", "-maxdepth", "1", "-type", "f", "!", "-name",
        "ubuntu.sources", "-delete",
    ]);
    run_optional(&[
        "sudo", "sed", "-i", "s|azure.archive.ubuntu.com|archive.ubuntu.com|g",
        "/etc/apt/sources.list", UBUNTU_SOURCES,
    ]);
    with_one_retry(
        "sudo apt-get update -qq",
        "apt index update for the live fixture refused",
        || {
            run(&[
                "timeout", "-k", "10", "90", "sudo", "apt-get",
                "-o", "Acquire::ForceIPv4=true",
                "-o", "Acquire::Retries=3",
                "-o", "Acquire::http::Timeout=20",
                "-o", "Acquire::https::Timeout=20",
                "-o", "DPkg::Lock::Timeout=60",
                "update", "-qq",
            ])
        },
    )
}

/// `timeout` runs under `sudo` here so that it can signal a root-owned apt.
fn install_packages(what: &str, seconds: &str, packages: &[&str]) -> Result<(), String> {
    const AS_ROOT: &[&str] = &[
        "sudo", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "timeout", "-k", "10",
    ];
    let mut install = AS_ROOT.to_vec();
    install.extend([
        seconds, "apt-get", "install", "-y", "-q", "--no-install-recommends",
        "-o", "Dpkg::Use-Pty=0",
        "-o", "APT::Color=0",
        "-o", "Acquire::ForceIPv4=true",
        "-o", "DPkg::Lock::Timeout=60",
        "-o", "DPkg::Options::=--force-confdef",
        "-o", "DPkg::Options::=--force-confold",
        "-o", "Acquire::http::Timeout=30",
        "-o", "Acquire::https::Timeout=30",
        "-o", "Acquire::Retries=3",
    ]);
    install.extend_from_slice(packages);
    let mut repair = AS_ROOT.to_vec();
    repair.extend(["60", "dpkg", "--configure", "-a"]);

    run(&["sudo", "rm", "-f", MAN_DB_AUTO_UPDATE])?;
    with_one_retry(
        &format!("apt-get install {what}"),
        &format!("{what} refused or hung"),
        || {
            // An attempt that died in the middle of a package is repaired first.
            if let Err(error) = run(&repair) {
                eprintln!("{error}");
            }
            run(&install)
        },
    )
}

fn create_account(user: &str) -> Result<(), String> {
    run(&["sudo", "useradd", "-m", "-s", "/bin/bash", user])?;
    run_with_input(
        &["sudo", "chpasswd"],
        &format!("{user}:{FIXTURE_PASSWORD}\n"),
    )
}

fn provision_kdrive() -> Result<(), String> {
    run(&["sudo", "rm", "-f", POLICY_RC_D])?;
    println!("running: useradd x2gotest, chpasswd, sshd on 127.0.0.1:22222");
    create_account("x2gotest")?;
    let has_x2go_group = Command::new("getent")
        .args(["group", "x2gouser"])
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("spawn getent: {e}"))?
        .success();
    if has_x2go_group {
        run(&["sudo", "usermod", "-a", "-G", "x2gouser", "x2gotest"])?;
    }
    run(&["sudo", "mkdir", "-p", "/run/sshd"])?;
    run(&["sudo", "ssh-keygen", "-A"])?;
    run(&[
        "sudo", "/usr/sbin/sshd", "-p", "22222",
        "-o", "ListenAddress=127.0.0.1",
        "-o", "PasswordAuthentication=yes",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "UsePAM=yes",
    ])
}

fn openssl(args: &[&str]) -> Result<(), String> {
    run_checked_captured(
        "openssl",
        args,
        |_| {},
        |e| format!("spawn openssl: {e}"),
        |out| {
            format!(
                "openssl {} failed: {}\n{}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )
    .map(|_| ())
}

/// Writes a throwaway CA and a loopback server certificate below `fixture`.
fn create_rdp_certificates(fixture: &str) -> Result<(), String> {
    let at = |name: &str| format!("{fixture}/{name}");
    openssl(&[
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=SSHBoss test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", &at("ca.key"), "-out", &at("ca.pem"),
    ])?;
    openssl(&[
        "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
        "-keyout", &at("server.key"), "-out", &at("server.csr"),
    ])?;
    std::fs::write(at("ext.cnf"), RDP_SERVER_EXTENSIONS)
        .map_err(|e| format!("write {}: {e}", at("ext.cnf")))?;
    openssl(&[
        "x509", "-req", "-in", &at("server.csr"), "-CA", &at("ca.pem"), "-CAkey", &at("ca.key"),
        "-CAcreateserial", "-days", "2", "-extfile", &at("ext.cnf"), "-out", &at("server.pem"),
    ])
}

/// The fingerprint column of `ssh-keygen -l` output.
fn key_fingerprint(listing: &str) -> Result<&str, String> {
    listing
        .split_whitespace()
        .nth(1)
        .filter(|field| field.starts_with("SHA256:"))
        .ok_or_else(|| format!("ssh-keygen did not report a SHA-256 fingerprint: {listing:?}"))
}

fn provision_rdp() -> Result<(), String> {
    let runner_temp = std::env::var("RUNNER_TEMP")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or("RUNNER_TEMP must be set")?;
    let fixture = format!("{runner_temp}/sshboss-rdp-fixture");
    std::fs::create_dir_all(&fixture).map_err(|e| format!("create {fixture}: {e}"))?;

    create_account("rdptest")?;
    create_rdp_certificates(&fixture)?;
    for (mode, name, target) in [
        ("600", "server.key", "/etc/xrdp/sshboss-test.key"),
        ("644", "server.pem", "/etc/xrdp/sshboss-test.pem"),
    ] {
        run(&[
            "sudo", "install", "-o", "xrdp", "-g", "xrdp", "-m", mode,
            &format!("{fixture}/{name}"), target,
        ])?;
    }
    run(&[
        "sudo", "sed", "-i",
        "-e", "s|^port=3389$|port=tcp://.:3389|",
        "-e", "s|^security_layer=.*|security_layer=tls|",
        "-e", "s|^certificate=.*|certificate=/etc/xrdp/sshboss-test.pem|",
        "-e", "s|^key_file=.*|key_file=/etc/xrdp/sshboss-test.key|",
        "/etc/xrdp/xrdp.ini",
    ])?;
    run(&["sudo", "install", "-d", "-m", "1777", "/tmp/sshboss-live-rdp"])?;
    run_with_input(&["sudo", "tee", "/home/rdptest/.xsession"], RDP_XSESSION)?;
    run(&["sudo", "chown", "rdptest:rdptest", "/home/rdptest/.xsession"])?;
    run(&["sudo", "chmod", "700", "/home/rdptest/.xsession"])?;
    // Each connection must start a fresh .xsession (see RDP_XSESSION):
    // KillDisconnected ends the session on disconnect instead of leaving
    // it for reconnect, so per-session `ready`/`result` state is never
    // carried over from a previous test phase.
    run(&[
        "sudo", "sh", "-c",
        "grep -q '^KillDisconnected=' /etc/xrdp/sesman.ini && sed -i 's/^KillDisconnected=.*/KillDisconnected=true/' /etc/xrdp/sesman.ini || sed -i '/^\\[Sessions\\]/a KillDisconnected=true' /etc/xrdp/sesman.ini",
    ])?;
    run(&["sudo", "systemctl", "restart", "xrdp-sesman", "xrdp"])?;
    run(&["sudo", "systemctl", "--no-pager", "--full", "status", "xrdp-sesman", "xrdp"])?;

    // A separate loopback SSH daemon is the jump carrier for the same RDP server.
    // The test pins this disposable daemon's actual host key before forwarding.
    run(&["sudo", "mkdir", "-p", "/run/sshd"])?;
    run(&["sudo", "ssh-keygen", "-A"])?;
    run(&[
        "sudo", "/usr/sbin/sshd", "-p", "22223", "-h", SSH_HOST_KEY,
        "-o", "ListenAddress=127.0.0.1",
        "-o", "PasswordAuthentication=yes",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "UsePAM=yes",
        "-o", "AllowTcpForwarding=yes",
    ])?;
    let listing = run_checked_captured(
        "ssh-keygen",
        &["-lf", &format!("{SSH_HOST_KEY}.pub"), "-E", "sha256"],
        |_| {},
        |e| format!("spawn ssh-keygen: {e}"),
        |out| {
            format!(
                "ssh-keygen -lf {SSH_HOST_KEY}.pub failed: {}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )?;
    let listing = String::from_utf8_lossy(&listing.stdout);
    let pin = format!("{fixture}/ssh-fingerprint");
    std::fs::write(&pin, format!("{}\n", key_fingerprint(&listing)?))
        .map_err(|e| format!("write {pin}: {e}"))
}

/// Provision the disposable Windows RDP host for the verified-TLS lane:
/// a self-signed localhost certificate bound to RDP-Tcp, TLS-only security
/// (no NLA), and the `rdptest` fixture account in Remote Desktop Users.
/// Prints `SSHBOSS_RDP_CA=` and `SSHBOSS_RDP_WINDOWS_PASSWORD=` lines to
/// stdout for the workflow to append to `$GITHUB_ENV`; all other output and
/// the provisioning script's own output go to stderr.
#[cfg(windows)]
fn provision_windows_rdp() -> Result<(), String> {
    // Windows local-account password policy enforces complexity, unlike the
    // Linux lanes: the fixture password must mix cases, a digit and a symbol.
    const WINDOWS_FIXTURE_PASSWORD: &str = "SshBoss-Fixture-9";
    const PROVISION_PS1: &str = r#"$ErrorActionPreference = 'Stop'
$fixture = '__FIXTURE_DIR__'
New-Item -ItemType Directory -Force -Path $fixture | Out-Null

$password = ConvertTo-SecureString '__PASSWORD__' -AsPlainText -Force
if (Get-LocalUser -Name 'rdptest' -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name 'rdptest' -Password $password -PasswordNeverExpires $true -AccountNeverExpires $true
} else {
    New-LocalUser -Name 'rdptest' -Password $password -PasswordNeverExpires -AccountNeverExpires -Description 'SSHBoss disposable CI fixture' | Out-Null
}
if (-not (Get-LocalGroupMember -Group 'Remote Desktop Users' -Member 'rdptest' -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group 'Remote Desktop Users' -Member 'rdptest'
}

$cert = New-SelfSignedCertificate -Type SSLServerAuthentication -Subject 'CN=localhost' -DnsName 'localhost', '127.0.0.1' -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 2048 -HashAlgorithm SHA256 -CertStoreLocation 'Cert:\LocalMachine\My'
$general = Get-WmiObject -Class 'Win32_TSGeneralSetting' -Namespace 'root\cimv2\terminalservices' | Where-Object { $_.TerminalName -eq 'RDP-Tcp' }
if ($null -eq $general) { throw 'RDP-Tcp general settings not found' }
$result = $general.SetSSLCertificateThumbprint($cert.Thumbprint)
if ($result.ReturnValue -ne 0) { throw "SetSSLCertificateThumbprint failed with $($result.ReturnValue)" }

$server = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Set-ItemProperty -Path $server -Name 'fDenyTSConnections' -Value 0
$tcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Set-ItemProperty -Path $tcp -Name 'SecurityLayer' -Value 2
Set-ItemProperty -Path $tcp -Name 'UserAuthentication' -Value 0

Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue | Enable-NetFirewallRule

$b64 = [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
$pem = "-----BEGIN CERTIFICATE-----`r`n$b64`r`n-----END CERTIFICATE-----`r`n"
Set-Content -Path (Join-Path $fixture 'ca.pem') -Value $pem -Encoding Ascii -NoNewline

Restart-Service -Name 'TermService' -Force -Confirm:$false
$deadline = (Get-Date).AddSeconds(90)
while ($true) {
    if (Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue) { break }
    if ((Get-Date) -gt $deadline) { throw 'TermService did not start listening on 3389' }
    Start-Sleep -Seconds 2
}
"#;
    let runner_temp = std::env::var("RUNNER_TEMP")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or("RUNNER_TEMP must be set")?;
    let fixture = format!("{runner_temp}\\sshboss-rdp-fixture");
    std::fs::create_dir_all(&fixture).map_err(|e| format!("create {fixture}: {e}"))?;
    let script_path = format!("{fixture}\\provision.ps1");
    let script = PROVISION_PS1
        .replace("__FIXTURE_DIR__", &fixture)
        .replace("__PASSWORD__", WINDOWS_FIXTURE_PASSWORD);
    std::fs::write(&script_path, script).map_err(|e| format!("write {script_path}: {e}"))?;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", &script_path])
        .output()
        .map_err(|e| format!("spawn powershell.exe: {e}"))?;
    eprint!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(format!("windows RDP provisioning script failed with {}", output.status));
    }
    println!("SSHBOSS_RDP_CA={fixture}\\ca.pem");
    println!("SSHBOSS_RDP_WINDOWS_PASSWORD={WINDOWS_FIXTURE_PASSWORD}");
    Ok(())
}

#[cfg(not(windows))]
fn provision_windows_rdp() -> Result<(), String> {
    Err("live-windows-rdp-provision only runs on a Windows fixture runner".to_string())
}

/// Runs one fixture subcommand. These rewrite apt sources, create accounts with
/// a published password and start daemons as root, so they refuse to run
/// anywhere but a GitHub Actions runner.
pub fn run_cli(subcommand: &str, args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("{subcommand} takes no arguments"));
    }
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        return Err(format!(
            "{subcommand} reconfigures the machine it runs on; it only runs on a disposable GitHub Actions runner"
        ));
    }
    match subcommand {
        "live-fixture-update-apt" => update_apt(),
        "live-kdrive-install-server" => install_packages(
            "the X2Go server, KDrive, sshd and xterm",
            "150",
            KDRIVE_SERVER_PACKAGES,
        ),
        "live-kdrive-install-desktop" => install_packages(
            "the desktop session packages",
            "210",
            KDRIVE_DESKTOP_PACKAGES,
        ),
        "live-kdrive-provision" => provision_kdrive(),
        "live-rdp-provision" => provision_rdp(),
        "live-windows-rdp-provision" => provision_windows_rdp(),
        other => Err(format!("unknown live fixture subcommand: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retry_runs_at_most_twice_and_reports_the_second_verdict() {
        for (failures, expected_calls, succeeds) in [(0, 1, true), (1, 2, true), (2, 2, false)] {
            let mut calls = 0;
            let result = with_one_retry("fixture", "the fixture refused", || {
                calls += 1;
                if calls <= failures {
                    Err(format!("refusal {calls}"))
                } else {
                    Ok(())
                }
            });
            assert_eq!(calls, expected_calls);
            assert_eq!(result.is_ok(), succeeds);
        }
    }

    #[test]
    fn the_fingerprint_is_the_second_column_or_an_error() {
        assert_eq!(
            key_fingerprint("256 SHA256:abc/DEF+1 root@runner (ED25519)\n").unwrap(),
            "SHA256:abc/DEF+1"
        );
        assert!(key_fingerprint("").is_err());
        assert!(key_fingerprint("ssh_host_ed25519_key.pub is not a public key file.").is_err());
    }
}

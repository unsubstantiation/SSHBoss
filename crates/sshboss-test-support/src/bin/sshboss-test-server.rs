//! Standalone CLI entrypoint for SSHBoss's pure-Rust loopback test servers
//! (`dav`, `s3`, `ftp`, `sftp`, `proxy`).
//!
//! Used by shell/PowerShell smoke harnesses (`tools/android_emulator_smoke.sh`,
//! `tools/windows_automation_smoke.ps1`) that run outside a Rust test process.
//! Reads the same `SSHBOSS_TEST_*` environment variables as the retired Python
//! fixtures, prints `READY <port>` on stdout (flushed), and runs until killed.

use std::io::Write as _;
use std::path::PathBuf;

use sshboss_test_support::{
    DavServerConfig, DavTestServer, FtpServerConfig, FtpTestServer, ProxyServerConfig,
    ProxyTestServer, S3ServerConfig, S3TestServer, SftpServerConfig, SftpTestServer,
};

enum RunningServer {
    Dav(DavTestServer),
    S3(S3TestServer),
    Ftp(FtpTestServer),
    Sftp(SftpTestServer),
    Proxy(ProxyTestServer),
}

impl RunningServer {
    fn port(&self) -> u16 {
        match self {
            Self::Dav(s) => s.port(),
            Self::S3(s) => s.port(),
            Self::Ftp(s) => s.port(),
            Self::Sftp(s) => s.port(),
            Self::Proxy(s) => s.port(),
        }
    }
}

#[tokio::main]
async fn main() {
    let kind = std::env::args().nth(1).unwrap_or_default();
    let ca_out = std::env::var_os("SSHBOSS_TEST_CA_OUT").map(PathBuf::from);

    let server = match kind.as_str() {
        "dav" => RunningServer::Dav(DavTestServer::start(DavServerConfig::from_env()).await),
        "s3" => {
            let s = S3TestServer::start(S3ServerConfig::from_env()).await;
            if let Some(ref out) = ca_out {
                std::fs::write(out, s.ca_cert_pem()).expect("write SSHBOSS_TEST_CA_OUT");
            }
            RunningServer::S3(s)
        }
        "ftp" => {
            let s = FtpTestServer::start(FtpServerConfig::from_env()).await;
            if let Some(ref out) = ca_out {
                if !s.ca_cert_pem().is_empty() {
                    std::fs::write(out, s.ca_cert_pem()).expect("write SSHBOSS_TEST_CA_OUT");
                }
            }
            RunningServer::Ftp(s)
        }
        "sftp" => RunningServer::Sftp(SftpTestServer::start(SftpServerConfig::from_env()).await),
        "proxy" => {
            let mut cfg = ProxyServerConfig::from_env();
            cfg.echo_stdout = true;
            RunningServer::Proxy(ProxyTestServer::start(cfg).await)
        }
        other => {
            eprintln!("Usage: sshboss-test-server <dav|s3|ftp|sftp|proxy> (got {other:?})");
            std::process::exit(2);
        }
    };

    println!("READY {}", server.port());
    let _ = std::io::stdout().flush();

    let _ = tokio::signal::ctrl_c().await;
    drop(server);
}

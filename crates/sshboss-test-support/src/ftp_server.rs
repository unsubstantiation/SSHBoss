//! Pure-Rust filesystem-backed loopback FTP / FTPES / implicit FTPS server
//! (`FtpTestServer`) replacing `source/linux/tests/TestFtpServer.py` and the
//! `pyftpdlib` dependency.

use std::fs::OpenOptions;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

use crate::generate_test_tls_pki;
use crate::http1::civil_from_days;

const USER: &str = "testuser";
const PASSWORD: &str = "testpass";

#[derive(Debug, Clone)]
pub struct FtpServerConfig {
    pub port: u16,
    pub root: PathBuf,
    pub tls: bool,
    pub implicit_tls: bool,
    pub throttle: bool,
    pub login_gate: Option<PathBuf>,
    pub login_gate_timeout: Duration,
    pub drop_after_dele: usize,
}

impl Default for FtpServerConfig {
    fn default() -> Self {
        Self {
            port: 0,
            root: std::env::temp_dir().join("sshboss-ftp-root"),
            tls: false,
            implicit_tls: false,
            throttle: false,
            login_gate: None,
            login_gate_timeout: Duration::from_secs(120),
            drop_after_dele: 0,
        }
    }
}

impl FtpServerConfig {
    pub fn from_env() -> Self {
        let gate_timeout = std::env::var("SSHBOSS_TEST_FTP_LOGIN_GATE_TIMEOUT")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(120.0);
        let implicit_tls = std::env::var("SSHBOSS_TEST_FTP_IMPLICIT").as_deref() == Ok("1")
            || std::env::var("SSHBOSS_TEST_FTP_IMPLICIT_TLS").as_deref() == Ok("1");
        let tls = implicit_tls || std::env::var("SSHBOSS_TEST_FTP_TLS").as_deref() == Ok("1");
        Self {
            port: std::env::var("SSHBOSS_TEST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            root: std::env::var_os("SSHBOSS_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::temp_dir().join("sshboss-ftp-root")),
            tls,
            implicit_tls,
            throttle: std::env::var("SSHBOSS_TEST_FTP_THROTTLE").as_deref() == Ok("1"),
            login_gate: std::env::var_os("SSHBOSS_TEST_FTP_LOGIN_GATE")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            login_gate_timeout: Duration::from_secs_f64(gate_timeout.max(0.1)),
            drop_after_dele: std::env::var("SSHBOSS_TEST_FTP_DROP_AFTER_DELE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        }
    }
}

struct FtpShared {
    cfg: FtpServerConfig,
    tls_acceptor: Option<TlsAcceptor>,
    stou_seq: AtomicU64,
    dele_count: AtomicUsize,
}

pub struct FtpTestServer {
    port: u16,
    ca_cert_pem: Vec<u8>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl FtpTestServer {
    pub async fn start(cfg: FtpServerConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build FtpTestServer runtime");
        std::fs::create_dir_all(&cfg.root).expect("create FtpTestServer root");
        let (tls_acceptor, ca_cert_pem) = if cfg.tls {
            let pki = generate_test_tls_pki(0x22);
            (
                Some(TlsAcceptor::from(Arc::clone(&pki.server_config))),
                pki.ca_cert_pem,
            )
        } else {
            (None, Vec::new())
        };
        let bind_port = cfg.port;
        let shared = Arc::new(FtpShared {
            cfg,
            tls_acceptor,
            stou_seq: AtomicU64::new(1),
            dele_count: AtomicUsize::new(0),
        });
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        rt.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", bind_port))
                .await
                .expect("bind FtpTestServer");
            let port = listener.local_addr().expect("ftp local_addr").port();
            let _ = ready_tx.send(port);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let _ = tcp.set_nodelay(true);
                        let conn_shared = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let _ = serve_ftp_conn(tcp, conn_shared).await;
                        });
                    }
                }
            }
        });
        let port = ready_rx.await.expect("FtpTestServer ready");
        Self {
            port,
            ca_cert_pem,
            shutdown_tx: Some(shutdown_tx),
            rt: Some(rt),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn ca_cert_pem(&self) -> &[u8] {
        &self.ca_cert_pem
    }

    pub fn write_ca_cert(&self, dir: &Path) -> PathBuf {
        let path = dir.join("ftp-test-ca.pem");
        std::fs::write(&path, &self.ca_cert_pem).expect("write FTP test CA PEM");
        path
    }
}

impl Drop for FtpTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

enum FtpCtrl {
    Plain(BufReader<TcpStream>),
    Tls(BufReader<TlsStream<TcpStream>>),
}

impl FtpCtrl {
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    async fn read_line(&mut self, out: &mut String) -> std::io::Result<usize> {
        out.clear();
        match self {
            Self::Plain(r) => r.read_line(out).await,
            Self::Tls(r) => r.read_line(out).await,
        }
    }

    async fn write_reply(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(r) => {
                r.get_mut().write_all(bytes).await?;
                r.get_mut().flush().await
            }
            Self::Tls(r) => {
                r.get_mut().write_all(bytes).await?;
                r.get_mut().flush().await
            }
        }
    }

    fn into_abrupt_drop(self) {
        match self {
            Self::Plain(r) => drop(r),
            Self::Tls(r) => {
                let (tcp, _) = r.into_inner().into_inner();
                drop(tcp);
            }
        }
    }
}

enum FtpData {
    Plain(TcpStream),
    Tls(TlsStream<TcpStream>),
}

impl FtpData {
    async fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_chunk(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Plain(mut s) => {
                s.flush().await?;
                let _ = s.shutdown().await;
                Ok(())
            }
            Self::Tls(mut s) => {
                s.flush().await?;
                let _ = s.shutdown().await;
                Ok(())
            }
        }
    }
}

enum DataSetup {
    None,
    Passive(TcpListener),
    Active(SocketAddr),
}

fn normalize_virtual(cwd: &str, arg: &str) -> String {
    let joined = if arg.is_empty() {
        cwd.to_string()
    } else if arg.starts_with('/') {
        arg.to_string()
    } else if cwd == "/" {
        format!("/{arg}")
    } else {
        format!("{cwd}/{arg}")
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn map_to_fs(root: &Path, vpath: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for comp in Path::new(vpath.trim_start_matches('/')).components() {
        if let Component::Normal(seg) = comp {
            out.push(seg);
        }
    }
    out
}

fn format_compact_utc(secs: i64) -> String {
    let ts = secs.max(0);
    let days = ts.div_euclid(86_400);
    let rem = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn parse_compact_utc(s: &str) -> Option<i64> {
    let digits = s.split('.').next().unwrap_or(s);
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let y: i32 = digits[0..4].parse().ok()?;
    let mo: u32 = digits[4..6].parse().ok()?;
    let d: u32 = digits[6..8].parse().ok()?;
    let h: i64 = digits[8..10].parse().ok()?;
    let mi: i64 = digits[10..12].parse().ok()?;
    let se: i64 = digits[12..14].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

fn metadata_mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn metadata_unix_mode(meta: &std::fs::Metadata) -> u32 {
    sshboss_platform::gui_os::metadata_posix_ids_and_mode(meta).2 & 0o7777
}

fn mlsx_facts(meta: &std::fs::Metadata) -> String {
    let ftype = if meta.file_type().is_symlink() {
        "OS.unix=symlink"
    } else if meta.is_dir() {
        "dir"
    } else {
        "file"
    };
    let size = if meta.is_dir() { 0 } else { meta.len() };
    let modify = format_compact_utc(metadata_mtime_secs(meta));
    let mode = metadata_unix_mode(meta);
    format!("type={ftype};size={size};modify={modify};unix.mode=0{mode:03o};")
}

async fn open_data_stream(
    setup: DataSetup,
    prot_private: bool,
    acceptor: Option<&TlsAcceptor>,
) -> std::io::Result<FtpData> {
    let tcp = match setup {
        DataSetup::Passive(listener) => {
            let (s, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "PASV timeout"))??;
            let _ = s.set_nodelay(true);
            s
        }
        DataSetup::Active(addr) => {
            let s = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "PORT timeout"))??;
            let _ = s.set_nodelay(true);
            s
        }
        DataSetup::None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "No PASV/EPSV/PORT configured",
            ));
        }
    };
    if prot_private {
        let acc = acceptor.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "TLS not configured")
        })?;
        let tls = acc.accept(tcp).await?;
        Ok(FtpData::Tls(tls))
    } else {
        Ok(FtpData::Plain(tcp))
    }
}

async fn throttle_sleep_if_needed(throttle: bool) {
    if throttle {
        // 16 KiB per 62.5 ms ~= 256 KiB/s, matching pyftpdlib ThrottledDTPHandler.
        tokio::time::sleep(Duration::from_millis(62)).await;
    }
}

async fn serve_ftp_conn(tcp: TcpStream, shared: Arc<FtpShared>) -> std::io::Result<()> {
    let mut ctrl = if shared.cfg.implicit_tls {
        let acc = shared.tls_acceptor.as_ref().expect("implicit TLS acceptor");
        let tls = acc.accept(tcp).await?;
        FtpCtrl::Tls(BufReader::new(tls))
    } else {
        FtpCtrl::Plain(BufReader::new(tcp))
    };

    ctrl.write_reply(b"220 SSHBoss FTP test server ready.\r\n")
        .await?;

    let mut pending_user: Option<String> = None;
    let mut authed = false;
    let mut prot_private = false;
    let mut cwd = "/".to_string();
    let mut rest_offset: u64 = 0;
    let mut rnfr_path: Option<PathBuf> = None;
    let mut data_setup = DataSetup::None;
    let mut line = String::new();

    loop {
        let n = ctrl.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            continue;
        }
        let (verb_raw, arg) = match trimmed.split_once(' ') {
            Some((v, a)) => (v, a.trim_start()),
            None => (trimmed, ""),
        };
        let verb = verb_raw.to_ascii_uppercase();

        match verb.as_str() {
            "AUTH" => {
                let kind = arg.to_ascii_uppercase();
                if shared.cfg.tls && !ctrl.is_tls() && (kind == "TLS" || kind == "SSL") {
                    ctrl.write_reply(b"234 AUTH TLS successful.\r\n").await?;
                    let FtpCtrl::Plain(reader) = ctrl else {
                        unreachable!()
                    };
                    let plain = reader.into_inner();
                    let acc = shared.tls_acceptor.as_ref().expect("TLS acceptor");
                    let tls = acc.accept(plain).await?;
                    ctrl = FtpCtrl::Tls(BufReader::new(tls));
                } else {
                    ctrl.write_reply(b"504 Unsupported AUTH mechanism.\r\n")
                        .await?;
                }
                continue;
            }
            "PBSZ" => {
                if ctrl.is_tls() {
                    ctrl.write_reply(b"200 PBSZ=0 successful.\r\n").await?;
                } else {
                    ctrl.write_reply(b"503 PBSZ not allowed on plain control.\r\n")
                        .await?;
                }
                continue;
            }
            "PROT" => {
                if !ctrl.is_tls() {
                    ctrl.write_reply(b"503 PROT not allowed on plain control.\r\n")
                        .await?;
                } else if arg.eq_ignore_ascii_case("P") {
                    prot_private = true;
                    ctrl.write_reply(b"200 Protection set to Private.\r\n")
                        .await?;
                } else if arg.eq_ignore_ascii_case("C") && !shared.cfg.tls {
                    prot_private = false;
                    ctrl.write_reply(b"200 Protection set to Clear.\r\n")
                        .await?;
                } else {
                    ctrl.write_reply(b"534 Only PROT P is supported.\r\n")
                        .await?;
                }
                continue;
            }
            "FEAT" => {
                let mut feat = String::from(
                    "211-Features:\r\n UTF8\r\n MLST type*;size*;modify*;unix.mode*;\r\n MLSD\r\n SIZE\r\n MDTM\r\n MFMT\r\n REST STREAM\r\n EPSV\r\n PASV\r\n",
                );
                if shared.cfg.tls {
                    feat.push_str(" AUTH TLS\r\n PBSZ\r\n PROT\r\n");
                }
                feat.push_str("211 End\r\n");
                ctrl.write_reply(feat.as_bytes()).await?;
                continue;
            }
            "OPTS" => {
                ctrl.write_reply(b"200 Always in UTF8 mode.\r\n").await?;
                continue;
            }
            "SYST" => {
                ctrl.write_reply(b"215 UNIX Type: L8\r\n").await?;
                continue;
            }
            "NOOP" => {
                ctrl.write_reply(b"200 NOOP ok.\r\n").await?;
                continue;
            }
            "QUIT" => {
                ctrl.write_reply(b"221 Goodbye.\r\n").await?;
                return Ok(());
            }
            "USER" => {
                if shared.cfg.tls && !ctrl.is_tls() {
                    ctrl.write_reply(b"534 Policy requires SSL.\r\n").await?;
                    continue;
                }
                pending_user = Some(arg.to_string());
                authed = false;
                ctrl.write_reply(b"331 Username ok, send password.\r\n")
                    .await?;
                continue;
            }
            "PASS" => {
                if let Some(gate) = &shared.cfg.login_gate {
                    let deadline = Instant::now() + shared.cfg.login_gate_timeout;
                    while !gate.exists() {
                        if Instant::now() >= deadline {
                            ctrl.write_reply(b"530 Login gate was never released by the test.\r\n")
                                .await?;
                            return Ok(());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                if pending_user.as_deref() == Some(USER) && arg == PASSWORD {
                    authed = true;
                    ctrl.write_reply(b"230 Login successful.\r\n").await?;
                } else {
                    authed = false;
                    ctrl.write_reply(b"530 Authentication failed.\r\n").await?;
                }
                continue;
            }
            _ => {}
        }

        if !authed {
            ctrl.write_reply(b"530 Please login with USER and PASS.\r\n")
                .await?;
            continue;
        }

        match verb.as_str() {
            "PWD" | "XPWD" => {
                let escaped = cwd.replace('"', "\"\"");
                ctrl.write_reply(format!("257 \"{escaped}\" is the current directory.\r\n").as_bytes())
                    .await?;
            }
            "CWD" | "XCWD" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                if target_fs.is_dir() {
                    cwd = target_v;
                    ctrl.write_reply(b"250 Directory changed.\r\n").await?;
                } else {
                    ctrl.write_reply(b"550 No such directory.\r\n").await?;
                }
            }
            "CDUP" | "XCUP" => {
                cwd = normalize_virtual(&cwd, "..");
                ctrl.write_reply(b"250 Directory changed.\r\n").await?;
            }
            "TYPE" => {
                let upper = arg.to_ascii_uppercase();
                if upper.starts_with('I') || upper.starts_with('A') {
                    ctrl.write_reply(b"200 Type set.\r\n").await?;
                } else {
                    ctrl.write_reply(b"504 Unsupported TYPE.\r\n").await?;
                }
            }
            "MODE" | "STRU" | "ALLO" => {
                ctrl.write_reply(b"200 OK.\r\n").await?;
            }
            "REST" => {
                if let Ok(off) = arg.parse::<u64>() {
                    rest_offset = off;
                    ctrl.write_reply(format!("350 Restarting at {off}.\r\n").as_bytes())
                        .await?;
                } else {
                    ctrl.write_reply(b"501 Invalid REST offset.\r\n").await?;
                }
            }
            "EPSV" => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let p = listener.local_addr()?.port();
                data_setup = DataSetup::Passive(listener);
                ctrl.write_reply(
                    format!("229 Entering Extended Passive Mode (|||{p}|)\r\n").as_bytes(),
                )
                .await?;
            }
            "PASV" => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let p = listener.local_addr()?.port();
                data_setup = DataSetup::Passive(listener);
                ctrl.write_reply(
                    format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{})\r\n",
                        p / 256,
                        p % 256
                    )
                    .as_bytes(),
                )
                .await?;
            }
            "PORT" => {
                let nums: Vec<u16> = arg
                    .split(',')
                    .filter_map(|s| s.trim().parse::<u16>().ok())
                    .collect();
                if nums.len() == 6 && nums[..4].iter().all(|&x| x <= 255) {
                    let ip = IpAddr::from([
                        nums[0] as u8,
                        nums[1] as u8,
                        nums[2] as u8,
                        nums[3] as u8,
                    ]);
                    let port = nums[4] * 256 + nums[5];
                    data_setup = DataSetup::Active(SocketAddr::new(ip, port));
                    ctrl.write_reply(b"200 Active data address set.\r\n")
                        .await?;
                } else {
                    ctrl.write_reply(b"501 Invalid PORT syntax.\r\n").await?;
                }
            }
            "EPRT" => {
                let delim = arg.chars().next().unwrap_or('|');
                let parts: Vec<&str> = arg.split(delim).collect();
                if parts.len() >= 4 {
                    if let (Ok(ip), Ok(port)) =
                        (parts[2].parse::<IpAddr>(), parts[3].parse::<u16>())
                    {
                        data_setup = DataSetup::Active(SocketAddr::new(ip, port));
                        ctrl.write_reply(b"200 EPRT ok.\r\n").await?;
                        continue;
                    }
                }
                ctrl.write_reply(b"501 Invalid EPRT syntax.\r\n").await?;
            }
            "MLST" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                match std::fs::symlink_metadata(&target_fs) {
                    Ok(meta) => {
                        let facts = mlsx_facts(&meta);
                        let reply = format!("250-Listing {target_v}\r\n {facts} {target_v}\r\n250 End\r\n");
                        ctrl.write_reply(reply.as_bytes()).await?;
                    }
                    Err(_) => {
                        ctrl.write_reply(b"550 No such file or directory.\r\n")
                            .await?;
                    }
                }
            }
            "MLSD" | "LIST" | "NLST" => {
                if shared.cfg.tls && !prot_private {
                    ctrl.write_reply(
                        b"521 Data connection cannot be opened with this PROT setting.\r\n",
                    )
                    .await?;
                    continue;
                }
                let path_arg = if verb != "MLSD" && arg.starts_with('-') {
                    arg.split_once(' ').map(|(_, rest)| rest.trim()).unwrap_or("")
                } else {
                    arg
                };
                let target_v = normalize_virtual(&cwd, path_arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                let Ok(rd) = std::fs::read_dir(&target_fs) else {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 Not a directory.\r\n").await?;
                    continue;
                };
                let mut entries: Vec<(String, std::fs::Metadata)> = rd
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let meta = std::fs::symlink_metadata(e.path()).ok()?;
                        Some((name, meta))
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));

                let mut payload = String::new();
                for (name, meta) in entries {
                    match verb.as_str() {
                        "MLSD" => {
                            payload.push_str(&format!("{} {name}\r\n", mlsx_facts(&meta)));
                        }
                        "NLST" => {
                            payload.push_str(&format!("{name}\r\n"));
                        }
                        _ => {
                            let kind = if meta.is_dir() { 'd' } else { '-' };
                            let size = if meta.is_dir() { 0 } else { meta.len() };
                            payload.push_str(&format!(
                                "{kind}rwxr-xr-x 1 user group {size} Jan 01 00:00 {name}\r\n"
                            ));
                        }
                    }
                }

                let setup = std::mem::replace(&mut data_setup, DataSetup::None);
                ctrl.write_reply(b"150 Opening data connection.\r\n").await?;
                match open_data_stream(setup, prot_private, shared.tls_acceptor.as_ref()).await {
                    Ok(mut data) => {
                        let _ = data.write_chunk(payload.as_bytes()).await;
                        let _ = data.finish().await;
                        ctrl.write_reply(b"226 Transfer complete.\r\n").await?;
                    }
                    Err(_) => {
                        ctrl.write_reply(b"425 Cannot open data connection.\r\n")
                            .await?;
                    }
                }
            }
            "SIZE" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                match std::fs::metadata(&target_fs) {
                    Ok(meta) if meta.is_file() => {
                        ctrl.write_reply(format!("213 {}\r\n", meta.len()).as_bytes())
                            .await?;
                    }
                    _ => {
                        ctrl.write_reply(b"550 SIZE not available.\r\n").await?;
                    }
                }
            }
            "MDTM" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                match std::fs::metadata(&target_fs) {
                    Ok(meta) => {
                        let ts = format_compact_utc(metadata_mtime_secs(&meta));
                        ctrl.write_reply(format!("213 {ts}\r\n").as_bytes()).await?;
                    }
                    Err(_) => {
                        ctrl.write_reply(b"550 No such file.\r\n").await?;
                    }
                }
            }
            "MFMT" => {
                let Some((stamp, path_part)) = arg.split_once(' ') else {
                    ctrl.write_reply(b"501 Syntax error in MFMT.\r\n").await?;
                    continue;
                };
                let Some(epoch) = parse_compact_utc(stamp.trim()) else {
                    ctrl.write_reply(b"501 Invalid timestamp.\r\n").await?;
                    continue;
                };
                let target_v = normalize_virtual(&cwd, path_part.trim());
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                if sshboss_platform::terminal::set_local_file_mtime(&target_fs, epoch).is_ok() {
                    ctrl.write_reply(
                        format!("213 Modify={}; {target_v}\r\n", stamp.trim()).as_bytes(),
                    )
                    .await?;
                } else {
                    ctrl.write_reply(b"550 MFMT failed.\r\n").await?;
                }
            }
            "SITE" => {
                let (sub, sub_arg) = arg.split_once(' ').unwrap_or((arg, ""));
                if sub.eq_ignore_ascii_case("CHMOD") {
                    let Some((mode_str, path_part)) = sub_arg.trim().split_once(' ') else {
                        ctrl.write_reply(b"501 SITE CHMOD syntax error.\r\n").await?;
                        continue;
                    };
                    let Ok(mode) = u32::from_str_radix(mode_str.trim(), 8) else {
                        ctrl.write_reply(b"501 Invalid octal mode.\r\n").await?;
                        continue;
                    };
                    let target_v = normalize_virtual(&cwd, path_part.trim());
                    let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                    if sshboss_platform::terminal::set_local_permissions(&target_fs, mode & 0o7777)
                        .is_ok()
                    {
                        ctrl.write_reply(b"200 SITE CHMOD command successful.\r\n")
                            .await?;
                    } else {
                        ctrl.write_reply(b"550 SITE CHMOD failed.\r\n").await?;
                    }
                } else if sub.eq_ignore_ascii_case("UTIME") {
                    let Some((stamp, path_part)) = sub_arg.trim().split_once(' ') else {
                        ctrl.write_reply(b"501 SITE UTIME syntax error.\r\n").await?;
                        continue;
                    };
                    if let Some(epoch) = parse_compact_utc(stamp.trim()) {
                        let target_v = normalize_virtual(&cwd, path_part.trim());
                        let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                        if sshboss_platform::terminal::set_local_file_mtime(&target_fs, epoch)
                            .is_ok()
                        {
                            ctrl.write_reply(b"200 SITE UTIME ok.\r\n").await?;
                            continue;
                        }
                    }
                    ctrl.write_reply(b"550 SITE UTIME failed.\r\n").await?;
                } else {
                    ctrl.write_reply(b"502 Unsupported SITE command.\r\n").await?;
                }
            }
            "MKD" | "XMKD" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                if target_fs.exists() {
                    ctrl.write_reply(b"550 Directory already exists.\r\n")
                        .await?;
                } else if std::fs::create_dir(&target_fs).is_ok() {
                    let escaped = target_v.replace('"', "\"\"");
                    ctrl.write_reply(format!("257 \"{escaped}\" directory created.\r\n").as_bytes())
                        .await?;
                } else {
                    ctrl.write_reply(b"550 Create directory failed.\r\n")
                        .await?;
                }
            }
            "RMD" | "XRMD" => {
                let target_v = normalize_virtual(&cwd, arg);
                if target_v == "/" {
                    ctrl.write_reply(b"550 Cannot remove root.\r\n").await?;
                    continue;
                }
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                if std::fs::remove_dir(&target_fs).is_ok() {
                    ctrl.write_reply(b"250 Directory removed.\r\n").await?;
                } else {
                    ctrl.write_reply(b"550 Remove directory failed.\r\n")
                        .await?;
                }
            }
            "DELE" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                let meta = std::fs::symlink_metadata(&target_fs);
                let removed = match meta {
                    Ok(m) if !m.is_dir() => std::fs::remove_file(&target_fs).is_ok(),
                    _ => false,
                };
                if !removed {
                    ctrl.write_reply(b"550 Delete failed.\r\n").await?;
                    continue;
                }
                if shared.cfg.drop_after_dele > 0 {
                    let n = shared.dele_count.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == shared.cfg.drop_after_dele {
                        ctrl.into_abrupt_drop();
                        return Ok(());
                    }
                }
                ctrl.write_reply(b"250 File removed.\r\n").await?;
            }
            "RNFR" => {
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                if std::fs::symlink_metadata(&target_fs).is_ok() && target_v != "/" {
                    rnfr_path = Some(target_fs);
                    ctrl.write_reply(b"350 Ready for RNTO.\r\n").await?;
                } else {
                    rnfr_path = None;
                    ctrl.write_reply(b"550 RNFR source missing.\r\n").await?;
                }
            }
            "RNTO" => {
                let Some(src) = rnfr_path.take() else {
                    ctrl.write_reply(b"503 RNFR required first.\r\n").await?;
                    continue;
                };
                let target_v = normalize_virtual(&cwd, arg);
                let dst = map_to_fs(&shared.cfg.root, &target_v);
                if std::fs::rename(&src, &dst).is_ok() {
                    ctrl.write_reply(b"250 Rename successful.\r\n").await?;
                } else {
                    ctrl.write_reply(b"550 Rename failed.\r\n").await?;
                }
            }
            "RETR" => {
                if shared.cfg.tls && !prot_private {
                    ctrl.write_reply(
                        b"521 Data connection cannot be opened with this PROT setting.\r\n",
                    )
                    .await?;
                    continue;
                }
                let off = std::mem::replace(&mut rest_offset, 0);
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                let Ok(mut file) = tokio::fs::File::open(&target_fs).await else {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 File unavailable.\r\n").await?;
                    continue;
                };
                let Ok(meta) = file.metadata().await else {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 File unavailable.\r\n").await?;
                    continue;
                };
                if !meta.is_file() {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 Not a regular file.\r\n").await?;
                    continue;
                }
                if off > 0 && file.seek(std::io::SeekFrom::Start(off)).await.is_err() {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 Seek failed.\r\n").await?;
                    continue;
                }
                let setup = std::mem::replace(&mut data_setup, DataSetup::None);
                ctrl.write_reply(b"150 Opening binary data connection.\r\n")
                    .await?;
                let Ok(mut data) =
                    open_data_stream(setup, prot_private, shared.tls_acceptor.as_ref()).await
                else {
                    ctrl.write_reply(b"425 Cannot open data connection.\r\n")
                        .await?;
                    continue;
                };
                let mut buf = vec![0u8; 16 * 1024];
                let mut ok = true;
                loop {
                    match file.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if data.write_chunk(&buf[..n]).await.is_err() {
                                ok = false;
                                break;
                            }
                            throttle_sleep_if_needed(shared.cfg.throttle).await;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                let _ = data.finish().await;
                if ok {
                    ctrl.write_reply(b"226 Transfer complete.\r\n").await?;
                } else {
                    ctrl.write_reply(b"426 Transfer aborted.\r\n").await?;
                }
            }
            "STOR" | "APPE" => {
                if shared.cfg.tls && !prot_private {
                    ctrl.write_reply(
                        b"521 Data connection cannot be opened with this PROT setting.\r\n",
                    )
                    .await?;
                    continue;
                }
                let off = std::mem::replace(&mut rest_offset, 0);
                let target_v = normalize_virtual(&cwd, arg);
                let target_fs = map_to_fs(&shared.cfg.root, &target_v);
                let open_res = if verb == "APPE" {
                    tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&target_fs)
                        .await
                } else if off > 0 {
                    let mut f = tokio::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .open(&target_fs)
                        .await;
                    if let Ok(ref mut file) = f {
                        let _ = file.set_len(off).await;
                        let _ = file.seek(std::io::SeekFrom::Start(off)).await;
                    }
                    f
                } else {
                    tokio::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&target_fs)
                        .await
                };
                let Ok(mut file) = open_res else {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 Cannot open file for writing.\r\n")
                        .await?;
                    continue;
                };
                let setup = std::mem::replace(&mut data_setup, DataSetup::None);
                ctrl.write_reply(b"150 Opening binary data connection.\r\n")
                    .await?;
                let Ok(mut data) =
                    open_data_stream(setup, prot_private, shared.tls_acceptor.as_ref()).await
                else {
                    ctrl.write_reply(b"425 Cannot open data connection.\r\n")
                        .await?;
                    continue;
                };
                let mut buf = vec![0u8; 16 * 1024];
                let mut ok = true;
                loop {
                    match data.read_chunk(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if file.write_all(&buf[..n]).await.is_err() {
                                ok = false;
                                break;
                            }
                            let _ = file.flush().await;
                            throttle_sleep_if_needed(shared.cfg.throttle).await;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                let _ = file.flush().await;
                let _ = data.finish().await;
                if ok {
                    ctrl.write_reply(b"226 Transfer complete.\r\n").await?;
                } else {
                    ctrl.write_reply(b"426 Transfer aborted.\r\n").await?;
                }
            }
            "STOU" => {
                if shared.cfg.tls && !prot_private {
                    ctrl.write_reply(
                        b"521 Data connection cannot be opened with this PROT setting.\r\n",
                    )
                    .await?;
                    continue;
                }
                rest_offset = 0;
                // Determine target directory and prefix (`STOU <dir>/.sshboss-upload-` or bare `STOU`).
                let (dir_v, base_prefix) = if arg.is_empty() {
                    (cwd.clone(), ".sshboss-upload-".to_string())
                } else {
                    let norm_arg = if arg.starts_with('/') {
                        arg.to_string()
                    } else if cwd == "/" {
                        format!("/{arg}")
                    } else {
                        format!("{cwd}/{arg}")
                    };
                    match norm_arg.rsplit_once('/') {
                        Some(("", base)) => ("/".to_string(), base.to_string()),
                        Some((parent, base)) => (
                            normalize_virtual(&cwd, parent),
                            if base.is_empty() {
                                ".sshboss-upload-".to_string()
                            } else {
                                base.to_string()
                            },
                        ),
                        None => (cwd.clone(), norm_arg),
                    }
                };
                let dir_fs = map_to_fs(&shared.cfg.root, &dir_v);
                // Atomically create and keep open the unique stage file BEFORE replying 150 FILE:!
                // That ensures mid-upload rename + replacement at the original pathname writes only
                // to the originally opened inode.
                let mut opened: Option<(std::fs::File, String)> = None;
                for _ in 0..1024 {
                    let seq = shared.stou_seq.fetch_add(1, Ordering::Relaxed);
                    let nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .subsec_nanos();
                    let leaf = format!("{base_prefix}{seq}-{nanos:08x}");
                    let candidate_fs = dir_fs.join(&leaf);
                    if let Ok(std_file) = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&candidate_fs)
                    {
                        let v_stage = if dir_v == "/" {
                            format!("/{leaf}")
                        } else {
                            format!("{dir_v}/{leaf}")
                        };
                        opened = Some((std_file, v_stage));
                        break;
                    }
                }
                let Some((std_file, v_stage)) = opened else {
                    data_setup = DataSetup::None;
                    ctrl.write_reply(b"550 Cannot allocate unique file.\r\n")
                        .await?;
                    continue;
                };
                let mut file = tokio::fs::File::from_std(std_file);
                let setup = std::mem::replace(&mut data_setup, DataSetup::None);
                ctrl.write_reply(format!("150 FILE: {v_stage}\r\n").as_bytes())
                    .await?;
                let Ok(mut data) =
                    open_data_stream(setup, prot_private, shared.tls_acceptor.as_ref()).await
                else {
                    ctrl.write_reply(b"425 Cannot open data connection.\r\n")
                        .await?;
                    continue;
                };
                let mut buf = vec![0u8; 16 * 1024];
                let mut ok = true;
                loop {
                    match data.read_chunk(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if file.write_all(&buf[..n]).await.is_err() {
                                ok = false;
                                break;
                            }
                            let _ = file.flush().await;
                            throttle_sleep_if_needed(shared.cfg.throttle).await;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                let _ = file.flush().await;
                let _ = data.finish().await;
                if ok {
                    ctrl.write_reply(b"226 Transfer complete.\r\n").await?;
                } else {
                    ctrl.write_reply(b"426 Transfer aborted.\r\n").await?;
                }
            }
            "ABOR" => {
                data_setup = DataSetup::None;
                ctrl.write_reply(b"226 ABOR successful.\r\n").await?;
            }
            _ => {
                ctrl.write_reply(b"502 Command not implemented.\r\n")
                    .await?;
            }
        }
    }
}

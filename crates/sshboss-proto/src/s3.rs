//! Pure-Rust Amazon S3 / S3-compatible object storage client (`S3Session`
//! implementing `RemoteSession`) built on `reqwest` + `tls.rs` +
//! `sshboss_crypto::sigv4` + XXE-safe `roxmltree`, porting `S3Client.{h,cpp}`:
//! - Bucket (`ListAllMyBuckets`) and prefix (`ListObjectsV2`) directory listings
//! - `HEAD` stat, zero-byte `key/` folder markers, `CopyObject` / `UploadPartCopy`
//! - Resumable Multipart Upload (`CreateMultipartUpload`, `UploadPart` skipping
//!   verified completed parts on retry, `CompleteMultipartUpload`, and automatic
//!   `AbortMultipartUpload` on non-resumable error)
//! - Byte-range `GET` resume and full S3 Object Versioning (`ListObjectVersions`,
//!   `?versionId=` stat, download, and delete)

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rand::{Rng, RngExt};
use sshboss_crypto::digests::sha256_hex;
use sshboss_crypto::sigv4::{region_from_s3_host, sign_generic_request, sign_s3_request, GenericSignParams, S3SignParams};
use sshboss_types::{FileEntry, ProtocolScheme};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::listing::format_utc_timestamp;
use crate::proxy::ProxyConfig;
use crate::ssh::SshConnectConfig;
use crate::tls::{build_rustls_client_config, TlsSettings};
use crate::uri::{encode_component, encode_path};
use crate::xml::escape_text as xml_escape;
use crate::tunnel::{close_relay_and_jump, connect_socks5_jump_relay, Socks5JumpRelay, SshJumpTunnel};
use crate::webdav::{build_reqwest_proxy, parse_http_date, reject_xxe_declarations};
use crate::{header_text, ProgressCallback, ProtoError, RateLimiter, RemoteSession, TransferRequest};

pub const DEFAULT_MULTIPART_THRESHOLD: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MIN_PART_SIZE: u64 = 8 * 1024 * 1024;

// Shared by checkpoint cleanup and live-session capture adoption. Never include
// a password, secret key or bearer token in a persisted/logged scope value.
fn endpoint_account_scope(cfg: &S3ConnectConfig, region: &str) -> String {
    let identity = format!("{}\0{}\0{}\0{}\0{}\0{}", cfg.use_https, cfg.host.to_lowercase(), cfg.port, region, cfg.path_style, cfg.access_key_id);
    sha256_hex(identity.as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectVersion {
    pub key: String,
    pub version_id: String,
    pub is_latest: bool,
    pub is_delete_marker: bool,
    pub size: u64,
    pub mtime: i64,
}

/// Resumable checkpoint for an in-flight S3 multipart upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartCheckpoint {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub total_size: u64,
    pub part_size: u64,
    /// `part_number (1..=10000) -> ETag`
    pub completed_parts: BTreeMap<u32, String>,
    /// SHA-256 of the source bytes for each confirmed part.
    pub completed_part_sha256: BTreeMap<u32, String>,
    /// Persisted before completion. A lost response requires reconciliation,
    /// never automatic upload-ID adoption, abort, or a fresh overwrite.
    pub completion_started: bool,
}

fn unique_xml_child_text<'a, 'input: 'a>(
    root: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<&'a str> {
    let mut nodes = root
        .children()
        .filter(|node| node.is_element() && node.tag_name().name() == name);
    let first = nodes.next()?;
    if nodes.next().is_some() || first.children().any(|node| node.is_element()) {
        return None;
    }
    first.text()
}

fn confirm_multipart_response(xml: &str, bucket: &str, key: &str) -> Result<(), ProtoError> {
    reject_xxe_declarations(xml)?;
    let document = roxmltree::Document::parse(xml)
        .map_err(|_| ProtoError::Transport("S3 multipart completion response is malformed; destination may exist.".into()))?;
    let root = document.root_element();
    let field = |name| unique_xml_child_text(root, name);
    if root.tag_name().name() != "CompleteMultipartUploadResult"
        || field("Bucket") != Some(bucket) || field("Key") != Some(key)
        || field("ETag").is_none_or(|value| value.trim().is_empty())
    {
        return Err(ProtoError::Transport("S3 multipart completion was not confirmed for the requested object; destination may exist.".into()));
    }
    Ok(())
}


// An initiation response establishes authority to send subsequent parts to an
// upload ID. Never adopt an ID from a different object or an ambiguous wrapper.
fn confirm_multipart_initiation(xml: &str, bucket: &str, key: &str) -> Result<String, ProtoError> {
    reject_xxe_declarations(xml)?;
    let invalid = || ProtoError::Transport("S3 multipart initiation was not confirmed for the requested object; no upload ID was adopted.".into());
    let document = roxmltree::Document::parse(xml).map_err(|_| invalid())?;
    let root = document.root_element();
    let field = |name| unique_xml_child_text(root, name);
    if root.tag_name().name() != "InitiateMultipartUploadResult"
        || field("Bucket") != Some(bucket) || field("Key") != Some(key)
    {
        return Err(invalid());
    }
    let upload_id = field("UploadId").filter(|id| !id.trim().is_empty() && *id == id.trim())
        .ok_or_else(invalid)?;
    Ok(upload_id.to_owned())
}

impl MultipartCheckpoint {
    fn ensure_resumable(&self) -> Result<(), ProtoError> {
        if self.completion_started {
            return Err(ProtoError::Transport("S3 multipart completion is unresolved; inspect the destination before retrying. The checkpoint was retained.".into()));
        }
        Ok(())
    }

    // Only the exact contiguous part set verified by this attempt may be
    // completed. Persisted sidecars are not authority for extra remote parts.
    fn completion_xml(&self, verified_parts: u32) -> Result<String, ProtoError> {
        if !(1..=10_000).contains(&verified_parts)
            || self.completed_parts.len() != verified_parts as usize
        {
            return Err(ProtoError::Transport("S3 checkpoint part manifest does not match the verified source.".into()));
        }
        let mut xml = String::from("<CompleteMultipartUpload>");
        for number in 1..=verified_parts {
            let etag = self.completed_parts.get(&number).filter(|value| !value.trim().is_empty())
                .ok_or_else(|| ProtoError::Transport("S3 checkpoint has a missing or empty confirmed part.".into()))?;
            xml.push_str(&format!("<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag></Part>", xml_escape(etag)));
        }
        xml.push_str("</CompleteMultipartUpload>");
        Ok(xml)
    }
}

/// Thread-safe store of active multipart checkpoints: vault records in the
/// application, so interrupted uploads resume, or memory without a vault.
#[derive(Default)]
pub struct MultipartResumeStore {
    entries: Mutex<HashMap<String, MultipartCheckpoint>>,
    vault: Option<(PathBuf, Arc<dyn sshboss_platform::SecretVault>)>,
    // Serialize attempts sharing this store. This is process-local only;
    // separately constructed stores and other processes are not coordinated.
    upload_lock: Mutex<()>,
}

impl MultipartResumeStore {
    pub fn new_in_memory() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The vault stores each target independently; all reads and writes fail
    /// closed while it is locked.
    pub fn with_vault(root: PathBuf, vault: Arc<dyn sshboss_platform::SecretVault>) -> Arc<Self> {
        Arc::new(Self { vault: Some((root, vault)), ..Self::default() })
    }

    fn domain(target_id: &str) -> String {
        format!("s3-resume:{}", sha256_hex(target_id.as_bytes()))
    }

    async fn get(&self, target_id: &str) -> Result<Option<MultipartCheckpoint>, ProtoError> {
        let Some((root, vault)) = &self.vault else { return Ok(self.entries.lock().await.get(target_id).cloned()); };
        vault.read_protected(root, &Self::domain(target_id)).map_err(|e| ProtoError::Transport(format!("Cannot read S3 checkpoint: {e}")))?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|e| ProtoError::Transport(format!("Invalid S3 checkpoint: {e}")))).transpose()
    }

    async fn upsert(&self, target_id: String, cp: MultipartCheckpoint) -> Result<(), ProtoError> {
        let Some((root, vault)) = &self.vault else { self.entries.lock().await.insert(target_id, cp); return Ok(()); };
        let bytes = Zeroizing::new(serde_json::to_vec(&cp).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 checkpoint: {e}")))?);
        vault.write_protected(root, &Self::domain(&target_id), &bytes).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 checkpoint: {e}")))
    }

    async fn persist_completion_intent(&self, target_id: &str, cp: &mut MultipartCheckpoint) -> Result<(), ProtoError> {
        cp.completion_started = true;
        self.upsert(target_id.to_string(), cp.clone()).await
    }

    async fn remove(&self, target_id: &str) -> Result<(), ProtoError> {
        let Some((root, vault)) = &self.vault else { self.entries.lock().await.remove(target_id); return Ok(()); };
        vault.remove_protected(root, &Self::domain(target_id)).map_err(|e| ProtoError::Transport(format!("Cannot remove S3 checkpoint: {e}")))
    }
}

/// Where conditional upload IDs that need crash recovery are kept: records in
/// the vault of a configuration directory, each owned through an empty lock
/// file in that directory.
#[derive(Clone)]
pub struct ConditionalCleanup {
    pub config_dir: PathBuf,
    pub vault: Arc<dyn sshboss_platform::SecretVault>,
}

const CLEANUP_DOMAIN: &str = "s3-cleanup:";

impl ConditionalCleanup {
    fn lock_dir(&self) -> PathBuf { self.config_dir.join("s3-conditional-cleanup") }

    fn lock_path(&self, id: &str) -> PathBuf { self.lock_dir().join(format!("upload-{id}.lock")) }

    fn read(&self, domain: &str) -> Result<Option<Zeroizing<Vec<u8>>>, ProtoError> {
        self.vault.read_protected(&self.config_dir, domain).map_err(|e| ProtoError::Transport(format!("Cannot read S3 cleanup record: {e}")))
    }
}

#[derive(Serialize, Deserialize)]
struct ConditionalUploadRecord {
    endpoint: String,
    bucket: String,
    key: String,
    upload_id: String,
}

/// One owned multipart upload. The exclusive OS lock stays held for the full
/// transfer, so another running app instance cannot abort it.
struct ConditionalUploadJournal {
    _owner: std::fs::File,
    cleanup: ConditionalCleanup,
    domain: String,
}

// Open only ordinary, singly-linked journal files, never symlinks or other
// special files. The lock is acquired before examining or updating contents.
// The handle inspection is OS-specific and therefore lives in `sshboss-platform`
// (`open_regular_file_no_follow`); this function only adds the lock.
fn try_open_journal(path: &Path) -> Option<std::fs::File> {
    let file = sshboss_platform::open_private_file_no_follow(path).ok()?;
    file.try_lock().ok()?;
    Some(file)
}

// Uniform reservoir sampling gives every eligible record a chance on each
// reconnect, without retaining more than the bounded number of file locks.
fn sample_cleanup_record<T>(sample: &mut Vec<T>, item: T, seen: usize, rng: &mut impl Rng) {
    const LIMIT: usize = 4;
    if sample.len() < LIMIT { sample.push(item); }
    else {
        let slot = rng.random_range(0..seen);
        if slot < LIMIT { sample[slot] = item; }
    }
}

impl ConditionalUploadJournal {
    fn create(cleanup: &ConditionalCleanup, record: &ConditionalUploadRecord) -> Result<Self, ProtoError> {
        let directory = cleanup.lock_dir();
        sshboss_platform::create_private_dir(&directory).map_err(|e| ProtoError::Transport(format!("Cannot create S3 cleanup directory: {e}")))?;
        let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 cleanup record: {e}")))?);
        let (owner, id) = match Self::reuse_owner(cleanup, &directory)? {
            Some(reused) => reused,
            None => {
                let id = sshboss_crypto::random::unique_hex(16);
                let file = sshboss_platform::create_private_file(&cleanup.lock_path(&id)).map_err(|e| ProtoError::Transport(format!("Cannot create S3 cleanup lock: {e}")))?;
                file.lock().map_err(|e| ProtoError::Transport(format!("Cannot lock S3 cleanup record: {e}")))?;
                (file, id)
            }
        };
        let domain = format!("{CLEANUP_DOMAIN}{id}");
        cleanup.vault.write_protected(&cleanup.config_dir, &domain, &bytes).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 cleanup record: {e}")))?;
        Ok(Self { _owner: owner, cleanup: cleanup.clone(), domain })
    }

    /// Reuse an empty ownership lock only after acquiring it and confirming
    /// that no encrypted record still refers to it.
    fn reuse_owner(cleanup: &ConditionalCleanup, directory: &Path) -> Result<Option<(std::fs::File, String)>, ProtoError> {
        let Ok(entries) = std::fs::read_dir(directory) else { return Ok(None); };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_prefix("upload-").and_then(|s| s.strip_suffix(".lock")).filter(|id| sshboss_crypto::digests::is_lower_hex(id, 32)) else { continue; };
            let Some(file) = try_open_journal(&entry.path()) else { continue; };
            if cleanup.read(&format!("{CLEANUP_DOMAIN}{id}"))?.is_none() { return Ok(Some((file, id.to_string()))); }
        }
        Ok(None)
    }

    // The lock file stays: another process might have opened its pathname.
    fn mark_resolved(&self) -> Result<(), ProtoError> {
        self.cleanup.vault.remove_protected(&self.cleanup.config_dir, &self.domain).map_err(|e| ProtoError::Transport(format!("Cannot remove S3 cleanup record: {e}")))
    }
}

/// How an expired S3 session token is renewed. Refresh is opt-in because
/// it needs long-term base credentials that AWS STS will exchange for a
/// temporary session; a site whose access key is already temporary must
/// keep renewing its token out of band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3TokenRefreshMode {
    Off,
    /// Call STS `GetSessionToken` with the site's base credentials when
    /// the stored token is expired or within five minutes of expiring.
    Sts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3TokenRefresh {
    pub mode: S3TokenRefreshMode,
    /// Requested STS session duration in seconds (clamped to the
    /// 900..=129600 range STS accepts for `GetSessionToken`).
    pub duration_secs: u32,
    /// STS endpoint base URL (for example a regional or S3-compatible
    /// endpoint). `None` derives `https://sts.<region>.amazonaws.com`
    /// for AWS hosts and refuses custom endpoints.
    pub endpoint: Option<String>,
}

impl Default for S3TokenRefresh {
    fn default() -> Self {
        Self { mode: S3TokenRefreshMode::Off, duration_secs: 43_200, endpoint: None }
    }
}

/// One STS-minted credential set, handed to the persistence callback in
/// `S3ConnectConfig` so the caller can store it in the vault beside the
/// site's long-term base credentials (which are never replaced).
#[derive(Clone)]
pub struct S3RefreshedCredentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
    pub expires_at_ms: u64,
}

#[derive(Clone)]
pub struct S3ConnectConfig {
    pub use_https: bool,
    pub host: String,
    pub port: u16,
    pub region: Option<String>,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    /// When the session token stops working (Unix ms), if known. Signing
    /// refuses an expired token with an explicit error instead of sending a
    /// request the provider will reject with an opaque 403.
    pub session_token_expires_at_ms: Option<u64>,
    /// STS-minted credentials paired with `session_token`, when a previous
    /// refresh was persisted. They are used for S3 signing only; STS
    /// refresh requests are always signed with the base
    /// `access_key_id` / `secret_access_key` above, so an expired minted
    /// set can never brick the site's ability to refresh again.
    pub effective_access_key_id: Option<String>,
    pub effective_secret_access_key: Option<Zeroizing<String>>,
    /// Opt-in STS renewal of an expired or nearly expired session token.
    pub token_refresh: S3TokenRefresh,
    /// Called once per successful refresh with the minted credentials so
    /// the caller can persist them next to the site. Callback failures
    /// must not fail the connection: the minted set is used in memory for
    /// this session and refreshed again at the next connect.
    pub on_credentials_refreshed: Option<Arc<dyn Fn(&S3RefreshedCredentials) + Send + Sync>>,
    /// Default bucket if `remote_path` does not begin with `/<bucket>/`.
    pub default_bucket: Option<String>,
    /// Use path-style `https://host:port/bucket/key` URLs (default `true` for
    /// custom endpoints/IPs, `false` for `*.amazonaws.com` virtual-hosted when desired).
    pub path_style: bool,
    pub multipart_threshold: u64,
    pub min_part_size: u64,
    /// When `false`, leaves unfinished multipart checkpoints intact on error so
    /// the caller can retry and resume from the last completed part.
    pub abort_multipart_on_error: bool,
    pub resume_store: Arc<MultipartResumeStore>,
    pub conditional_cleanup: Option<ConditionalCleanup>,
    pub extra_signed_headers: BTreeMap<String, String>,
    /// Headers signed and sent exclusively on object write operations (`PUT`, `CreateMultipartUpload`, `CopyObject`).
    pub object_write_headers: BTreeMap<String, String>,
    pub tls: TlsSettings,
    pub proxy: Option<ProxyConfig>,
    pub timeout: Duration,
}

impl Default for S3ConnectConfig {
    fn default() -> Self {
        Self {
            use_https: true,
            host: "s3.us-east-1.amazonaws.com".to_string(),
            port: 443,
            region: None,
            access_key_id: String::new(),
            secret_access_key: Zeroizing::new(String::new()),
            session_token: None,
            session_token_expires_at_ms: None,
            effective_access_key_id: None,
            effective_secret_access_key: None,
            token_refresh: S3TokenRefresh::default(),
            on_credentials_refreshed: None,
            default_bucket: None,
            path_style: true,
            multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
            min_part_size: DEFAULT_MIN_PART_SIZE,
            abort_multipart_on_error: true,
            resume_store: MultipartResumeStore::new_in_memory(),
            conditional_cleanup: None,
            extra_signed_headers: BTreeMap::new(),
            object_write_headers: BTreeMap::new(),
            tls: TlsSettings::default(),
            proxy: None,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Parses an STS `Expiration` timestamp (`2026-01-15T10:30:00Z`, with
/// optional fractional seconds or a numeric offset) to Unix milliseconds.
/// Returns `None` for anything else so refresh fails closed.
fn parse_sts_expiration(value: &str) -> Option<u64> {
    let s = value.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 19
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(&b'T') | Some(&b't') | Some(&b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let num = |start: usize, len: usize| -> Option<i64> {
        let digits = s.get(start..start + len)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<i64>().ok()
    };
    let year = num(0, 4)? as i32;
    let month = num(5, 2)?;
    let day = num(8, 2)?;
    let hour = num(11, 2)?;
    let minute = num(14, 2)?;
    let second = num(17, 2)?;
    if !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second > 60 {
        return None;
    }
    let month_dim = sshboss_types::date::days_in_month(year, month as u32)?;
    if day < 1 || day > month_dim as i64 {
        return None;
    }
    let days = sshboss_types::date::days_from_civil(year, month as u32, day as u32)?;
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let mut rest = &s[19..];
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits: usize = stripped.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &stripped[digits..];
    }
    let offset_secs: i64 = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.bytes().next() {
                Some(b'+') => 1i64,
                Some(b'-') => -1i64,
                _ => return None,
            };
            let tail = &rest[1..];
            let (hh, mm) = match parse_utc_offset_tail(tail) {
                Some(pair) => pair,
                None => return None,
            };
            if hh >= 24 || mm >= 60 {
                return None;
            }
            sign * (hh * 3_600 + mm * 60)
        }
    };
    let epoch_secs = local_secs.checked_sub(offset_secs)?;
    if epoch_secs < 0 {
        return None;
    }
    u64::try_from(epoch_secs).ok()?.checked_mul(1_000)
}

fn parse_utc_offset_tail(tail: &str) -> Option<(i64, i64)> {
    // Accepts `hh:mm`, `hhmm` and `hh` offset forms.
    let cleaned: String = tail.chars().filter(|c| *c != ':').collect();
    match cleaned.len() {
        2 => Some((cleaned.parse::<i64>().ok()?, 0)),
        4 => Some((cleaned[..2].parse::<i64>().ok()?, cleaned[2..].parse::<i64>().ok()?)),
        _ => None,
    }
}

/// Reads an S3 error response body and parses it into the typed error.
async fn s3_error_from_response(resp: reqwest::Response) -> ProtoError {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    parse_s3_error_xml(status, &body)
}

/// Refuses a non-success S3 HEAD response with the shared failure line.
fn ensure_s3_head_success(resp: &reqwest::Response, remote_path: &str) -> Result<(), ProtoError> {
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(ProtoError::Transport(format!(
            "S3 HEAD '{remote_path}' failed with HTTP {status}."
        )))
    }
}

fn parse_s3_error_xml(status: reqwest::StatusCode, body: &str) -> ProtoError {
    if reject_xxe_declarations(body).is_ok() {
        if let Ok(doc) = roxmltree::Document::parse(body) {
            let mut code = None;
            let mut msg = None;
            for node in doc.descendants().filter(|n| n.is_element()) {
                match node.tag_name().name() {
                    "Code" if code.is_none() => code = node.text().map(str::trim),
                    "Message" if msg.is_none() => msg = node.text().map(str::trim),
                    _ => {}
                }
            }
            if code.is_some() || msg.is_some() {
                return ProtoError::Transport(format!(
                    "S3 HTTP {status} ({}): {}",
                    code.unwrap_or("Error"),
                    msg.unwrap_or("request failed")
                ));
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        ProtoError::Transport(format!("S3 request failed with HTTP {status}."))
    } else {
        ProtoError::Transport(format!("S3 HTTP {status}: {trimmed}"))
    }
}

pub struct S3Session {
    cfg: S3ConnectConfig,
    region: String,
    client: Client,
    jump_tunnel: Option<Arc<SshJumpTunnel>>,
    socks_relay: Mutex<Option<Socks5JumpRelay>>,
}

struct S3ListedObject {
    // Absent when a malformed `Contents` element has no `Key` child. The
    // key-only listing must not turn that into an empty key at an empty prefix.
    key: Option<String>,
    size: u64,
    mtime: i64,
}

struct S3ListPage {
    objects: Vec<S3ListedObject>,
    common_prefixes: Vec<String>,
}

impl S3Session {
    pub async fn connect(
        mut cfg: S3ConnectConfig,
        tunnel_cfg: Option<&SshConnectConfig>,
        tunnel_local_port: u16,
    ) -> Result<Self, ProtoError> {
        let (jump_tunnel, socks_relay) =
            connect_socks5_jump_relay(tunnel_cfg, tunnel_local_port).await?;
        if let Some(relay) = socks_relay.as_ref() {
            cfg.proxy = Some(relay.proxy_config());
        }

        if cfg.access_key_id.trim().is_empty() || cfg.secret_access_key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 access key id and secret access key are required.".to_string(),
            ));
        }

        let region = cfg
            .region
            .clone()
            .filter(|r| !r.trim().is_empty())
            .or_else(|| region_from_s3_host(&cfg.host))
            .unwrap_or_else(|| "us-east-1".to_string());

        let tls_cfg = build_rustls_client_config(&cfg.tls)?;
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(tls_cfg)
            .connect_timeout(cfg.timeout);

        if let Some(proxy_cfg) = cfg.proxy.as_ref() {
            if let Some(proxy) = build_reqwest_proxy(proxy_cfg)? {
                builder = builder.proxy(proxy);
            } else {
                builder = builder.no_proxy();
            }
        } else {
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| ProtoError::Transport(format!("Failed to build S3 HTTP client: {e}")))?;

        let mut session = Self {
            cfg,
            region,
            client,
            jump_tunnel,
            socks_relay: Mutex::new(socks_relay),
        };
        session.refresh_if_needed().await?;
        session.retry_abandoned_conditional_uploads().await?;
        Ok(session)
    }

    fn cleanup_endpoint_id(&self) -> String {
        // Hash, rather than persist, the access key identifier. Secrets and
        // session tokens are never recorded in the journal.
        endpoint_account_scope(&self.cfg, &self.region)
    }

    async fn retry_abandoned_conditional_uploads(&self) -> Result<(), ProtoError> {
        let Some(cleanup) = self.cfg.conditional_cleanup.as_ref() else { return Ok(()); };
        let endpoint = self.cleanup_endpoint_id();
        let candidates = {
            let mut selected = Vec::new();
            let mut seen = 0usize;
            let mut rng = rand::rng();
            for domain in cleanup.vault.list_protected_domains(&cleanup.config_dir, CLEANUP_DOMAIN).map_err(|e| ProtoError::Transport(format!("Cannot list S3 cleanup records: {e}")))? {
                let id = domain.strip_prefix(CLEANUP_DOMAIN).filter(|id| sshboss_crypto::digests::is_lower_hex(id, 32))
                    .ok_or_else(|| ProtoError::Transport("Invalid S3 cleanup record ID".into()))?;
                let path = cleanup.lock_path(id);
                // A missing lock cannot safely be interpreted as abandonment.
                if !path.try_exists().map_err(|e| ProtoError::Transport(format!("Cannot inspect S3 cleanup lock: {e}")))? {
                    return Err(ProtoError::Transport("S3 cleanup ownership lock is missing; recovery requires review".into()));
                }
                let Some(owner) = try_open_journal(&path) else { continue; };
                let Some(bytes) = cleanup.read(&domain)? else { continue; };
                let record: ConditionalUploadRecord = serde_json::from_slice(&bytes).map_err(|e| ProtoError::Transport(format!("Invalid S3 cleanup record: {e}")))?;
                if record.bucket.is_empty() || record.key.is_empty() || record.upload_id.is_empty() { return Err(ProtoError::Transport("Invalid S3 cleanup record fields".into())); }
                if record.endpoint != endpoint { continue; }
                seen += 1;
                sample_cleanup_record(&mut selected, (ConditionalUploadJournal { _owner: owner, cleanup: cleanup.clone(), domain }, record), seen, &mut rng);
            }
            selected
        };
        for (journal, record) in candidates {
            let query = vec![("uploadId".to_string(), record.upload_id)];
            // Bound both request and body consumption; a stalled or oversized
            // error response must not hang reconnect or exhaust memory.
            let resolved = tokio::time::timeout(Duration::from_secs(3), async {
                let Ok(mut response) = self.send_signed(Method::DELETE, Some(&record.bucket), &record.key, &query, &[], Vec::new()).await else { return false; };
                if response.status().as_u16() == 204 { return true; }
                if response.status().as_u16() != 404 || response.content_length().is_some_and(|len| len > 64 * 1024) { return false; }
                let mut body = Vec::new();
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) if body.len() + chunk.len() <= 64 * 1024 => body.extend_from_slice(&chunk),
                        Ok(None) => break,
                        _ => return false,
                    }
                }
                let Ok(body) = std::str::from_utf8(&body) else { return false; };
                reject_xxe_declarations(body).is_ok() && roxmltree::Document::parse(body).ok().is_some_and(|doc| {
                    doc.root_element().tag_name().name() == "Error" && doc.root_element().children().any(|node| node.is_element() && node.tag_name().name() == "Code" && node.text() == Some("NoSuchUpload"))
                })
            }).await.unwrap_or(false);
            if resolved { journal.mark_resolved()?; }
            // Ambiguous errors leave the record for later inspection rather
            // than claiming cleanup succeeded.
        }
        Ok(())
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// Splits a remote path into `(Option<bucket>, key)`.
    /// `/` maps to `(None, "")` (or `(Some(default_bucket), "")` when `default_bucket` is set).
    fn split_bucket_and_key(&self, remote_path: &str) -> Result<(Option<String>, String), ProtoError> {
        let trimmed = remote_path.trim();
        let rel = trimmed.trim_start_matches('/');
        if rel.is_empty() || trimmed == "." {
            return Ok((self.cfg.default_bucket.clone(), String::new()));
        }
        if let Some(def_bkt) = self.cfg.default_bucket.as_ref() {
            if let Some(after) = rel.strip_prefix(&format!("{def_bkt}/")) {
                return Ok((Some(def_bkt.clone()), after.to_string()));
            }
            if rel == def_bkt {
                return Ok((Some(def_bkt.clone()), String::new()));
            }
            return Ok((Some(def_bkt.clone()), rel.to_string()));
        }
        match rel.split_once('/') {
            Some((bkt, rest)) => Ok((Some(bkt.to_string()), rest.to_string())),
            None => Ok((Some(rel.to_string()), String::new())),
        }
    }

    fn endpoint_for(&self, bucket: Option<&str>, key: &str) -> (String, String, String) {
        let scheme = if self.cfg.use_https { "https" } else { "http" };
        let default_port = if self.cfg.use_https { 443 } else { 80 };
        let raw_host = match (bucket, self.cfg.path_style) {
            (Some(bkt), false) => format!("{bkt}.{}", self.cfg.host),
            _ => self.cfg.host.clone(),
        };
        let authority_host = if raw_host.contains(':') && !raw_host.starts_with('[') {
            format!("[{raw_host}]")
        } else {
            raw_host
        };
        let host_header = if self.cfg.port == default_port {
            authority_host.clone()
        } else {
            format!("{authority_host}:{}", self.cfg.port)
        };

        let raw_path = match (bucket, self.cfg.path_style) {
            (None, _) => "/".to_string(),
            (Some(bkt), true) => {
                if key.is_empty() {
                    format!("/{bkt}")
                } else {
                    format!("/{bkt}/{key}")
                }
            }
            (Some(_), false) => {
                if key.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{key}")
                }
            }
        };
        let canonical_uri = encode_path(&raw_path);
        let base_url = format!("{scheme}://{}:{}{canonical_uri}", authority_host, self.cfg.port);
        (host_header, canonical_uri, base_url)
    }

    async fn send_signed(
        &self,
        method: Method,
        bucket: Option<&str>,
        key: &str,
        query_params: &[(String, String)],
        extra_headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<reqwest::Response, ProtoError> {
        if self.cfg.session_token.is_some() {
            if let Some(expires_at) = self.cfg.session_token_expires_at_ms {
                if sshboss_types::date::unix_now_ms() >= expires_at {
                    return Err(ProtoError::Transport(format!(
                        "The S3 session token expired at {}. Paste a renewed token (and its expiry) into the site settings before using this site again.",
                        sshboss_types::date::format_http_date((expires_at / 1000) as i64),
                    )));
                }
            }
        }
        // Even a token with no recorded expiry can be rejected mid-flight
        // by the provider; only an expiry the client can see ahead of time
        // needs the explicit opt-in refresh here.
        let (host_header, canonical_uri, base_url) = self.endpoint_for(bucket, key);
        let qs = query_params
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    encode_component(k)
                } else {
                    format!("{}={}", encode_component(k), encode_component(v))
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        let url = if qs.is_empty() {
            base_url
        } else {
            format!("{base_url}?{qs}")
        };

        let payload_sha256 = sha256_hex(&body);

        let mut custom_headers: Vec<(String, String)> = Vec::new();
        if let Some(tok) = self.cfg.session_token.as_deref().filter(|t| !t.is_empty()) {
            custom_headers.push(("x-amz-security-token".to_string(), tok.as_str().to_string()));
        }
        for (hk, hv) in &self.cfg.extra_signed_headers {
            custom_headers.push((hk.clone(), hv.clone()));
        }
        for (hk, hv) in extra_headers {
            custom_headers.push((hk.clone(), hv.clone()));
        }

        let (sign_access_key, sign_secret) = self.signing_credentials();
        let sig = sign_s3_request(&S3SignParams {
            method: method.as_str(),
            uri: &canonical_uri,
            query: &qs,
            host: &host_header,
            extra_headers: &custom_headers,
            payload_hash: &payload_sha256,
            epoch_seconds: sshboss_types::date::unix_now(),
            region: &self.region,
            access_key: &sign_access_key,
            secret_access_key: sign_secret.as_str(),
        });

        let mut req = self.client.request(method, url);
        for (hk, hv) in &sig.headers {
            req = req.header(hk, hv);
        }
        req = req.header("Authorization", sig.authorization);
        if !body.is_empty() {
            req = req.body(body);
        }

        req.send()
            .await
            .map_err(|e| ProtoError::Transport(format!("S3 HTTP request failed: {e}")))
    }

    /// Credentials used to sign S3 requests: the STS-minted pair when one
    /// rides with the session token, otherwise the site's base pair.
    fn signing_credentials(&self) -> (String, Zeroizing<String>) {
        match (&self.cfg.effective_access_key_id, &self.cfg.effective_secret_access_key) {
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => {
                (id.clone(), Zeroizing::new(secret.as_str().to_string()))
            }
            _ => (self.cfg.access_key_id.clone(), Zeroizing::new(self.cfg.secret_access_key.as_str().to_string())),
        }
    }

    /// Whether the configured session token needs renewing: it carries a
    /// known expiry that has passed or falls inside the five-minute
    /// refresh window. Tokens without a recorded expiry are never
    /// refreshed implicitly (an opaque provider 403 stays untouched).
    fn token_needs_refresh(&self) -> bool {
        if self.cfg.token_refresh.mode != S3TokenRefreshMode::Sts {
            return false;
        }
        if !self.cfg.session_token.as_deref().is_some_and(|t| !t.is_empty()) {
            return false;
        }
        match self.cfg.session_token_expires_at_ms {
            Some(expires_at) => sshboss_types::date::unix_now_ms() + 300_000 >= expires_at,
            None => false,
        }
    }

    async fn refresh_token_via_sts(&self) -> Result<S3RefreshedCredentials, ProtoError> {
        const MAX_STS_XML_BYTES: usize = 64 * 1024;
        let duration = self.cfg.token_refresh.duration_secs.clamp(900, 129_600);
        let base = match &self.cfg.token_refresh.endpoint {
            Some(endpoint) => endpoint.trim_end_matches('/').to_string(),
            None => {
                if self.cfg.use_https
                    && (self.cfg.host.ends_with("amazonaws.com") || self.cfg.host == "amazonaws.com")
                {
                    format!("https://sts.{}.amazonaws.com", self.region)
                } else {
                    return Err(ProtoError::Transport(
                        "S3 token refresh needs an STS endpoint for non-AWS S3 hosts; set one in the site settings".to_string(),
                    ));
                }
            }
        };
        let parsed: reqwest::Url = reqwest::Url::parse(&base)
            .map_err(|e| ProtoError::Transport(format!("Invalid STS endpoint: {e}")))?;
        if parsed.scheme() != "https" && !matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1")) {
            return Err(ProtoError::Transport(
                "STS endpoint must use HTTPS (plain HTTP is accepted only for localhost tests)".to_string(),
            ));
        }
        let host_only = parsed.host_str().unwrap_or_default();
        let host_only = if host_only.contains(':') && !host_only.starts_with('[') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_header = match parsed.port() {
            Some(port) => format!("{host_only}:{port}"),
            None => host_only,
        };
        let path = if parsed.path().is_empty() || parsed.path() == "/" {
            "/".to_string()
        } else {
            parsed.path().to_string()
        };
        let body = format!("Action=GetSessionToken&DurationSeconds={duration}&Version=2011-06-15");
        let payload_hash = sha256_hex(body.as_bytes());
        let extra_headers = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let signed = sign_generic_request(&GenericSignParams {
            method: "POST",
            uri: &path,
            query: "",
            host: &host_header,
            extra_headers: &extra_headers,
            payload_hash: &payload_hash,
            epoch_seconds: sshboss_types::date::unix_now(),
            region: &self.region,
            access_key: &self.cfg.access_key_id,
            secret_access_key: self.cfg.secret_access_key.as_str(),
            service: "sts",
            include_content_sha256: false,
        });
        let mut request = self.client.post(parsed.to_string());
        for (name, value) in &signed.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request = request.header("Authorization", signed.authorization);
        request = request.body(body);
        let response = request
            .send()
            .await
            .map_err(|e| ProtoError::Transport(format!("STS token refresh request failed: {e}")))?;
        let status = response.status();
        let xml = response
            .text()
            .await
            .map_err(|e| ProtoError::Transport(format!("Reading the STS response failed: {e}")))?;
        if xml.len() > MAX_STS_XML_BYTES {
            return Err(ProtoError::Transport(
                "STS response exceeded the size limit; refusing to use it".to_string(),
            ));
        }
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        reject_xxe_declarations(&xml)?;
        let doc = roxmltree::Document::parse(&xml)
            .map_err(|e| ProtoError::Transport(format!("Malformed STS response XML: {e}")))?;
        let field = |name: &str| -> Option<String> {
            doc.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == name)
                .and_then(|n| n.text())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        };
        let access_key_id = field("AccessKeyId").ok_or_else(|| {
            ProtoError::Transport("STS response did not include an access key".to_string())
        })?;
        let secret_access_key = field("SecretAccessKey").ok_or_else(|| {
            ProtoError::Transport("STS response did not include a secret access key".to_string())
        })?;
        let session_token = field("SessionToken").ok_or_else(|| {
            ProtoError::Transport("STS response did not include a session token".to_string())
        })?;
        let expiration = field("Expiration").ok_or_else(|| {
            ProtoError::Transport(
                "STS response did not include an expiration; refusing credentials of unknown lifetime".to_string(),
            )
        })?;
        let expires_at_ms = parse_sts_expiration(&expiration).ok_or_else(|| {
            ProtoError::Transport(
                "STS response expiration could not be parsed; refusing the minted credentials".to_string(),
            )
        })?;
        if expires_at_ms <= sshboss_types::date::unix_now_ms() {
            return Err(ProtoError::Transport(
                "STS returned credentials that are already expired".to_string(),
            ));
        }
        Ok(S3RefreshedCredentials {
            access_key_id,
            secret_access_key: Zeroizing::new(secret_access_key),
            session_token: Zeroizing::new(session_token),
            expires_at_ms,
        })
    }

    /// Renews the session token through STS when refresh is configured and
    /// the stored token is expired (or inside the refresh window), then
    /// hands the minted set to the persistence callback. Fail-closed: a
    /// failed refresh refuses the connection with the refresh error rather
    /// than falling back to the expired token.
    async fn refresh_if_needed(&mut self) -> Result<(), ProtoError> {
        if !self.token_needs_refresh() {
            return Ok(());
        }
        let refreshed = self.refresh_token_via_sts().await?;
        self.cfg.effective_access_key_id = Some(refreshed.access_key_id.clone());
        self.cfg.effective_secret_access_key =
            Some(Zeroizing::new(refreshed.secret_access_key.as_str().to_string()));
        self.cfg.session_token = Some(Zeroizing::new(refreshed.session_token.as_str().to_string()));
        self.cfg.session_token_expires_at_ms = Some(refreshed.expires_at_ms);
        if let Some(callback) = self.cfg.on_credentials_refreshed.as_ref() {
            callback(&refreshed);
        }
        Ok(())
    }

    async fn list_buckets(&self) -> Result<Vec<FileEntry>, ProtoError> {
        let resp = self
            .send_signed(Method::GET, None, "", &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp
            .text()
            .await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 bucket list failed: {e}")))?;
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        reject_xxe_declarations(&xml)?;
        let doc = roxmltree::Document::parse(&xml)
            .map_err(|e| ProtoError::Transport(format!("Malformed S3 bucket XML: {e}")))?;

        let mut entries = Vec::new();
        for bnode in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Bucket")
        {
            let mut name = None;
            let mut mtime = 0i64;
            for child in bnode.children().filter(|c| c.is_element()) {
                match child.tag_name().name() {
                    "Name" => name = child.text().map(str::trim),
                    "CreationDate" => {
                        if let Some(ts) = child.text().and_then(parse_http_date) {
                            mtime = ts;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(bname) = name.filter(|s| !s.is_empty()) {
                entries.push(FileEntry {
                    name: bname.to_string(),
                    size: 0,
                    is_dir: true,
                    is_symlink: false,
                    broken_link: false,
                    date: format_utc_timestamp(mtime),
                    mtime,
                    permissions: "drwxr-xr-x".to_string(),
                    owner: None,
                    group: None,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Lists object versions and delete markers under `remote_path` via
    /// `GET /bucket?versions&prefix=...`.
    pub async fn list_versions(&self, remote_path: &str) -> Result<Vec<S3ObjectVersion>, ProtoError> {
        let (Some(bucket), prefix_raw) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 version listing requires a bucket name.".to_string(),
            ));
        };
        let exact_match = !remote_path.ends_with('/') && !prefix_raw.is_empty();
        let mut versions = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut ver_marker: Option<String> = None;
        let mut seen_markers: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();

        loop {
            let mut qp = vec![
                ("versions".to_string(), String::new()),
                ("prefix".to_string(), prefix_raw.clone()),
            ];
            if let Some(km) = &key_marker {
                qp.push(("key-marker".to_string(), km.clone()));
            }
            if let Some(vm) = &ver_marker {
                qp.push(("version-id-marker".to_string(), vm.clone()));
            }
            let resp = self
                .send_signed(Method::GET, Some(&bucket), "", &qp, &[], Vec::new())
                .await?;
            let status = resp.status();
            let xml = resp.text().await.map_err(|e| {
                ProtoError::Transport(format!("Reading S3 ListObjectVersions XML failed: {e}"))
            })?;
            if !status.is_success() {
                return Err(parse_s3_error_xml(status, &xml));
            }
            reject_xxe_declarations(&xml)?;
            let doc = roxmltree::Document::parse(&xml)
                .map_err(|e| ProtoError::Transport(format!("Malformed S3 versions XML: {e}")))?;

            for node in doc.descendants().filter(|n| n.is_element()) {
                let tag = node.tag_name().name();
                if tag != "Version" && tag != "DeleteMarker" {
                    continue;
                }
                let mut key = String::new();
                let mut version_id = String::new();
                let mut is_latest = false;
                let mut size = 0u64;
                let mut mtime = 0i64;
                for c in node.children().filter(|c| c.is_element()) {
                    match c.tag_name().name() {
                        "Key" => key = c.text().unwrap_or("").to_string(),
                        "VersionId" => version_id = c.text().unwrap_or("").to_string(),
                        "IsLatest" => {
                            is_latest = c
                                .text()
                                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                                .unwrap_or(false)
                        }
                        "Size" => {
                            size = c
                                .text()
                                .and_then(|t| t.trim().parse().ok())
                                .unwrap_or(0)
                        }
                        "LastModified" => {
                            mtime = c.text().and_then(parse_http_date).unwrap_or(0);
                        }
                        _ => {}
                    }
                }
                if exact_match && key != prefix_raw {
                    continue;
                }
                versions.push(S3ObjectVersion {
                    key,
                    version_id,
                    is_latest,
                    is_delete_marker: tag == "DeleteMarker",
                    size,
                    mtime,
                });
            }

            let is_truncated = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "IsTruncated")
                .and_then(|n| n.text())
                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !is_truncated {
                break;
            }
            let next_km = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextKeyMarker")
                .and_then(|n| n.text())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectVersions response has no next key marker."
                            .to_string(),
                    )
                })?;
            let next_vm = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextVersionIdMarker")
                .and_then(|n| n.text())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectVersions response has no next version ID marker."
                            .to_string(),
                    )
                })?;
            if !seen_markers.insert((next_km.clone(), next_vm.clone())) {
                return Err(ProtoError::Transport(
                    "Truncated S3 ListObjectVersions response repeated its pagination marker."
                        .to_string(),
                ));
            }
            key_marker = Some(next_km);
            ver_marker = Some(next_vm);
        }
        Ok(versions)
    }

    async fn conditional_put(
        &self, remote_path: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), total_size: Option<u64>,
        progress: Option<&ProgressCallback>, header_name: &str, header_value: &str,
    ) -> Result<u64, ProtoError> {
        const MAX_CONDITIONAL_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_S3_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024 * 1024; // 5 TiB S3 protocol maximum
        let Some(expected) = total_size else { return Err(ProtoError::UnsupportedCapability("conditional upload without known size", self.scheme())); };
        if opts.append || opts.resume_offset != 0 {
            return Err(ProtoError::UnsupportedCapability("conditional resume or append", self.scheme()));
        }
        if expected > MAX_S3_OBJECT_BYTES {
            return Err(ProtoError::UnsupportedCapability("conditional uploads over 5 TiB", self.scheme()));
        }
        if expected > MAX_CONDITIONAL_BYTES {
            return self.conditional_multipart(remote_path, opts, source, expected, progress, header_name, header_value).await;
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 upload requires a bucket and object key.".to_string()));
        };
        if key.is_empty() { return Err(ProtoError::Transport("S3 object key must not be empty.".to_string())); }
        let mut payload = Vec::with_capacity(expected as usize);
        source.take(expected + 1).read_to_end(&mut payload).await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 upload source failed: {e}")))?;
        if payload.len() as u64 != expected {
            return Err(ProtoError::Transport("S3 upload source size changed during transfer.".to_string()));
        }
        let mut headers = self.write_headers_vec();
        headers.push((header_name.to_string(), header_value.to_string()));
        let response = self.send_signed(Method::PUT, Some(&bucket), &key, &[], &headers, payload).await?;
        let status = response.status();
        if status.as_u16() != 200 {
            let body = response.text().await.unwrap_or_default();
            return Err(ProtoError::Transport(format!("Conditional S3 PUT was not confirmed (HTTP {status}); destination may exist: {}", body.trim())));
        }
        if let Some(callback) = progress { callback(expected, expected); }
        Ok(expected)
    }

    // Each attempt owns a fresh upload ID; no path-based cleanup or resume of
    // another attempt is allowed. Completion carries the original precondition.
    async fn conditional_multipart(
        &self, remote_path: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), expected: u64,
        progress: Option<&ProgressCallback>, header_name: &str, header_value: &str,
    ) -> Result<u64, ProtoError> {
        let part_size = ((expected + 9_999) / 10_000).max(8 * 1024 * 1024) as usize;
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 upload requires a bucket and object key.".to_string()));
        };
        if key.is_empty() { return Err(ProtoError::Transport("S3 object key must not be empty.".to_string())); }
        let checkpoint = self.initiate_multipart(&bucket, &key, expected, part_size as u64).await
            .map_err(|e| ProtoError::Transport(format!("S3 multipart initiation was not confirmed; an unfinished upload may remain: {e}")))?;
        let upload_id = checkpoint.upload_id;
        let journal = if let Some(cleanup) = self.cfg.conditional_cleanup.as_ref() {
            let record = ConditionalUploadRecord { endpoint: self.cleanup_endpoint_id(), bucket: bucket.clone(), key: key.clone(), upload_id: upload_id.clone() };
            match ConditionalUploadJournal::create(cleanup, &record) {
                Ok(journal) => Some(journal),
                Err(error) => {
                    let query = vec![("uploadId".to_string(), upload_id.clone())];
                    let aborted = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(&bucket), &key, &query, &[], Vec::new())).await;
                    let confirmed = matches!(aborted, Ok(Ok(ref response)) if response.status().as_u16() == 204);
                    return Err(ProtoError::Transport(format!("{error}; multipart abort {} (upload ID '{upload_id}').", if confirmed { "confirmed" } else { "was not confirmed" })));
                }
            }
        } else { None };
        let result: Result<u64, ProtoError> = async {
            let mut parts: Vec<(u32, String)> = Vec::new();
            let mut transferred = 0u64;
            let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
            while transferred < expected {
                let size = ((expected - transferred) as usize).min(part_size);
                let mut data = vec![0u8; size];
                source.read_exact(&mut data).await.map_err(|e| ProtoError::Transport(format!("Reading S3 multipart source failed: {e}")))?;
                let number = parts.len() as u32 + 1;
                let query = vec![("partNumber".to_string(), number.to_string()), ("uploadId".to_string(), upload_id.clone())];
                let response = self.send_signed(Method::PUT, Some(&bucket), &key, &query, &[], data).await?;
                let status = response.status();
                let etag = header_text(&response, "etag").unwrap_or("").trim().to_string();
                if status.as_u16() != 200 || etag.is_empty() {
                    return Err(ProtoError::Transport(format!("S3 multipart part {number} was not confirmed (HTTP {status}).")));
                }
                parts.push((number, etag));
                transferred += size as u64;
                if let Some(callback) = progress { callback(transferred, expected); }
                limiter.consume(size).await;
            }
            // Detect growth and give an interruptible reader a final chance to
            // notice cancellation before the irreversible completion request.
            let mut extra = [0u8; 1];
            if source.read(&mut extra).await.map_err(|e| ProtoError::Transport(format!("Checking S3 multipart source failed: {e}")))? != 0 {
                return Err(ProtoError::Transport("S3 upload source size changed during transfer.".to_string()));
            }
            let mut xml = String::from("<CompleteMultipartUpload>");
            for (number, etag) in &parts {
                xml.push_str(&format!("<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag></Part>", xml_escape(etag)));
            }
            xml.push_str("</CompleteMultipartUpload>");
            let query = vec![("uploadId".to_string(), upload_id.clone())];
            let headers = vec![("content-type".to_string(), "application/xml".to_string()), (header_name.to_string(), header_value.to_string())];
            let response = self.send_signed(Method::POST, Some(&bucket), &key, &query, &headers, xml.into_bytes()).await?;
            let status = response.status();
            let body = response.text().await.map_err(|e| ProtoError::Transport(format!("S3 multipart completion response was not confirmed: {e}")))?;
            if status.as_u16() != 200 { return Err(parse_s3_error_xml(status, &body)); }
            confirm_multipart_response(&body, &bucket, &key)?;
            Ok(transferred)
        }.await;
        match result {
            Ok(bytes) => {
                if let Some(journal) = &journal { journal.mark_resolved().map_err(|e| ProtoError::Transport(format!("S3 object was uploaded, but its cleanup record could not be removed: {e}")))?; }
                Ok(bytes)
            }
            Err(error) => {
                // Abort only our upload ID; never delete the object pathname.
                // A lost completion response can still mean the object exists.
                let query = vec![("uploadId".to_string(), upload_id.clone())];
                let aborted = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(&bucket), &key, &query, &[], Vec::new())).await;
                let cleanup = match aborted {
                    Ok(Ok(response)) if response.status().as_u16() == 204 => {
                        let cleanup_result = journal.as_ref().map(|journal| journal.mark_resolved()).transpose();
                        match cleanup_result { Ok(_) => "Multipart upload was aborted; in-flight parts may still require lifecycle cleanup.".to_string(), Err(e) => format!("Multipart upload was aborted, but its cleanup record could not be removed: {e}") }
                    },
                    Ok(Ok(response)) => format!("Multipart abort was not confirmed (HTTP {}); upload ID '{}' may remain.", response.status(), upload_id),
                    Ok(Err(e)) => format!("Multipart abort was not confirmed; upload ID '{}' may remain: {e}", upload_id),
                    Err(_) => format!("Multipart abort timed out and was not confirmed; upload ID '{}' may remain.", upload_id),
                };
                Err(ProtoError::Transport(format!("{error}; {cleanup} The destination may already exist if completion was unconfirmed.")))
            }
        }
    }

    /// The `HEAD` reply for an object, or `None` when `remote_path` names no
    /// object or the server has none there.
    async fn head_object(
        &self,
        remote_path: &str,
        query: &[(String, String)],
    ) -> Result<Option<reqwest::Response>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Ok(None);
        };
        if key.is_empty() {
            return Ok(None);
        }
        let resp =
            self.send_signed(Method::HEAD, Some(&bucket), &key, query, &[], Vec::new()).await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        ensure_s3_head_success(&resp, remote_path)?;
        Ok(Some(resp))
    }

    /// S3 has no native chmod/utime, so the attempt is a self-copy with
    /// `MetadataDirective=REPLACE` carrying SSHBoss metadata headers
    /// (`x-amz-meta-sshmode`, `x-amz-meta-sshmtime`). Existing user
    /// metadata and the object's cache headers are preserved from the
    /// HEAD response. A refusal (missing copy permission, unsupported
    /// metadata directive, …) surfaces the server's own S3 error.
    async fn set_object_meta(
        &self,
        remote_path: &str,
        meta: &[(&str, &str)],
    ) -> Result<(), ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 object path requires bucket and key.".to_string(),
            ));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 object key must not be empty.".to_string(),
            ));
        }
        let Some(head) = self.head_object(remote_path, &[]).await? else {
            return Err(ProtoError::Transport(format!(
                "No such S3 object '{remote_path}'."
            )));
        };
        let mut headers = self.write_headers_vec();
        // `content-length` is deliberately not carried over: the copy
        // request body is empty, and repeating the source length would
        // make the server wait for bytes that never arrive.
        for name in [
            "content-type",
            "cache-control",
            "content-disposition",
            "content-encoding",
            "content-language",
            "expires",
        ] {
            if let Some(value) = header_text(&head, name) {
                headers.push((name.to_string(), value.to_string()));
            }
        }
        for (name, value) in head.headers().iter() {
            let lowered = name.as_str().to_ascii_lowercase();
            if lowered.starts_with("x-amz-meta-") {
                if let Ok(value) = value.to_str() {
                    headers.push((lowered, value.to_string()));
                }
            }
        }
        for (name, value) in meta {
            headers.push((format!("x-amz-meta-{name}"), (*value).to_string()));
        }
        headers.push((
            "x-amz-copy-source".to_string(),
            encode_path(&format!("/{bucket}/{key}")),
        ));
        headers.push((
            "x-amz-metadata-directive".to_string(),
            "REPLACE".to_string(),
        ));
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &key, &[], &headers, Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() || xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    pub async fn stat_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<Option<FileEntry>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Ok(None);
        };
        let qp = if version_id.is_empty() {
            Vec::new()
        } else {
            vec![("versionId".to_string(), version_id.to_string())]
        };
        let resp = self
            .send_signed(Method::HEAD, Some(&bucket), &key, &qp, &[], Vec::new())
            .await?;
        let is_delete_marker = header_text(&resp, "x-amz-delete-marker")
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        if resp.status().as_u16() == 404 && (version_id.is_empty() || !is_delete_marker) {
            return Ok(None);
        }
        if !version_id.is_empty() && (is_delete_marker || resp.status().as_u16() == 405) {
            return Err(ProtoError::Transport(format!(
                "S3 version '{version_id}' of '{remote_path}' is a delete marker and cannot be downloaded."
            )));
        }
        ensure_s3_head_success(&resp, remote_path)?;
        let size = header_text(&resp, "content-length")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mtime = header_text(&resp, "last-modified")
            .and_then(parse_http_date)
            .unwrap_or(0);
        let is_dir = key.ends_with('/');
        let leaf = key
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&bucket)
            .to_string();
        Ok(Some(FileEntry {
            name: leaf,
            size: if is_dir { 0 } else { size },
            is_dir,
            is_symlink: false,
            broken_link: false,
            date: format_utc_timestamp(mtime),
            mtime,
            permissions: if is_dir {
                "drwxr-xr-x".to_string()
            } else {
                "-rw-r--r--".to_string()
            },
            owner: None,
            group: None,
        }))
    }

    pub async fn remove_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 object deletion requires a bucket and key.".to_string(),
            ));
        };
        let qp = if version_id.is_empty() {
            Vec::new()
        } else {
            vec![("versionId".to_string(), version_id.to_string())]
        };
        let resp = self
            .send_signed(Method::DELETE, Some(&bucket), &key, &qp, &[], Vec::new())
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(s3_error_from_response(resp).await);
        }
        Ok(())
    }

    pub async fn restore_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        let trimmed_vid = version_id.trim();
        if trimmed_vid.is_empty() || trimmed_vid.chars().any(char::is_control) {
            return Err(ProtoError::Transport(
                "A valid S3 object version ID is required.".to_string(),
            ));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 version restore requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() || key.ends_with('/') {
            return Err(ProtoError::Transport(
                "S3 version restore requires a regular object key.".to_string(),
            ));
        }
        let Some(src_info) = self.stat_version(remote_path, trimmed_vid).await? else {
            return Err(ProtoError::Transport(format!(
                "S3 object version '{trimmed_vid}' for '{remote_path}' does not exist or is a delete marker."
            )));
        };
        if src_info.is_dir || src_info.is_symlink {
            return Err(ProtoError::Transport(
                "S3 version restore requires a regular object version.".to_string(),
            ));
        }
        let copy_source = format!(
            "{}?versionId={}",
            encode_path(&format!("/{bucket}/{key}")),
            encode_component(trimmed_vid)
        );
        if src_info.size > self.cfg.multipart_threshold {
            self.multipart_copy(&bucket, &key, &copy_source, src_info.size)
                .await?;
            return Ok(());
        }

        let mut headers = self.write_headers_vec();
        headers.push(("x-amz-copy-source".to_string(), copy_source));
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &key, &[], &headers, Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() || xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    /// Copies one object version with UploadPartCopy when it is larger than
    /// the ordinary copy limit. Both version restore and normal copy use this
    /// same framing, ETag validation, completion, and abort sequence.
    async fn multipart_copy(
        &self,
        dst_bucket: &str,
        dst_key: &str,
        copy_source: &str,
        source_size: u64,
    ) -> Result<(), ProtoError> {
        let min_part = self.cfg.min_part_size.max(5 * 1024);
        let part_size = if source_size > min_part * 9_999 {
            source_size.div_ceil(9_999)
        } else {
            min_part
        };
        let cp = self
            .initiate_multipart(dst_bucket, dst_key, source_size, part_size)
            .await?;
        let copy_res: Result<Vec<(u32, String)>, ProtoError> = async {
            let mut parts_etags = Vec::new();
            let mut offset = 0u64;
            let mut part_num = 1u32;
            while offset < source_size {
                let end = (offset + part_size).min(source_size) - 1;
                let qp = vec![
                    ("partNumber".to_string(), part_num.to_string()),
                    ("uploadId".to_string(), cp.upload_id.clone()),
                ];
                let hdrs = vec![
                    ("x-amz-copy-source".to_string(), copy_source.to_string()),
                    (
                        "x-amz-copy-source-range".to_string(),
                        format!("bytes={offset}-{end}"),
                    ),
                ];
                let resp = self
                    .send_signed(
                        Method::PUT,
                        Some(dst_bucket),
                        dst_key,
                        &qp,
                        &hdrs,
                        Vec::new(),
                    )
                    .await?;
                let st = resp.status();
                let xml = resp.text().await.unwrap_or_default();
                if !st.is_success() || xml.contains("<Error>") {
                    return Err(parse_s3_error_xml(st, &xml));
                }
                reject_xxe_declarations(&xml)?;
                let doc = roxmltree::Document::parse(&xml).map_err(|e| {
                    ProtoError::Transport(format!("Malformed UploadPartCopy XML: {e}"))
                })?;
                let etag = doc
                    .descendants()
                    .find(|n| n.is_element() && n.tag_name().name() == "ETag")
                    .and_then(|n| n.text())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ProtoError::Transport("UploadPartCopy XML missing ETag.".to_string())
                    })?
                    .to_string();
                parts_etags.push((part_num, etag));
                offset = end + 1;
                part_num += 1;
            }
            Ok(parts_etags)
        }
        .await;
        let parts_etags = match copy_res {
            Ok(parts) => parts,
            Err(err) => {
                self.abort_multipart(dst_bucket, dst_key, &cp.upload_id)
                    .await;
                return Err(err);
            }
        };
        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (pn, etag) in &parts_etags {
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{pn}</PartNumber><ETag>{}</ETag></Part>",
                xml_escape(etag)
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");
        let qp = vec![("uploadId".to_string(), cp.upload_id.clone())];
        let hdrs = vec![("content-type".to_string(), "application/xml".to_string())];
        let resp = self
            .send_signed(
                Method::POST,
                Some(dst_bucket),
                dst_key,
                &qp,
                &hdrs,
                complete_xml.into_bytes(),
            )
            .await?;
        let st = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !st.is_success() || xml.contains("<Error>") {
            self.abort_multipart(dst_bucket, dst_key, &cp.upload_id)
                .await;
            return Err(parse_s3_error_xml(st, &xml));
        }
        Ok(())
    }

    async fn abort_multipart(&self, bucket: &str, key: &str, upload_id: &str) {
        let qp = vec![("uploadId".to_string(), upload_id.to_string())];
        let _ = self
            .send_signed(Method::DELETE, Some(bucket), key, &qp, &[], Vec::new())
            .await;
    }

    async fn abort_multipart_confirmed(&self, bucket: &str, key: &str, upload_id: &str) -> Result<(), ProtoError> {
        let qp = vec![("uploadId".to_string(), upload_id.to_string())];
        let response = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(bucket), key, &qp, &[], Vec::new())).await
            .map_err(|_| ProtoError::Transport(format!("S3 multipart abort timed out; upload ID '{upload_id}' remains recorded")))??;
        if response.status().as_u16() != 204 {
            return Err(ProtoError::Transport(format!("S3 multipart abort was not confirmed (HTTP {}); upload ID '{upload_id}' remains recorded", response.status())));
        }
        Ok(())
    }

    async fn upload_multipart(
        &self,
        bucket: &str,
        key: &str,
        opts: &TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        let min_part = self.cfg.min_part_size.max(5 * 1024);
        let part_size = match total_size {
            Some(sz) if sz > min_part * 9_999 => sz.div_ceil(9_999),
            _ => min_part,
        };

        let store_id = format!("{}:{bucket}/{key}", self.cleanup_endpoint_id());
        let stored = self.cfg.resume_store.get(&store_id).await?;
        if let Some(existing) = &stored { existing.ensure_resumable()?; }
        let mut checkpoint = match stored {
            Some(existing)
                if existing.bucket == bucket && existing.key == key
                    && total_size.is_some_and(|sz| existing.total_size == sz)
                    && existing.part_size == part_size =>
            {
                existing
            }
            Some(stale) => {
                if self.cfg.resume_store.vault.is_some() {
                    self.abort_multipart_confirmed(bucket, key, &stale.upload_id).await?;
                } else {
                    self.abort_multipart(bucket, key, &stale.upload_id).await;
                }
                self.cfg.resume_store.remove(&store_id).await?;
                self.initiate_multipart(bucket, key, total_size.unwrap_or(0), part_size)
                    .await?
            }
            None => {
                self.initiate_multipart(bucket, key, total_size.unwrap_or(0), part_size)
                    .await?
            }
        };
        if let Err(error) = self.cfg.resume_store.upsert(store_id.clone(), checkpoint.clone()).await {
            self.abort_multipart(bucket, key, &checkpoint.upload_id).await;
            return Err(ProtoError::Transport(format!("{error}; multipart abort was requested for upload ID '{}' but may not have been confirmed.", checkpoint.upload_id)));
        }

        let mut part_number = 1u32;
        let mut verified_parts = 0u32;
        let mut transferred = 0u64;
        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
        let reported_total = total_size.unwrap_or(0);

        let upload_res: Result<(), ProtoError> = async {
            loop {
                let mut part_buf = Vec::with_capacity(part_size as usize);
                while (part_buf.len() as u64) < part_size {
                    let remain = (part_size as usize) - part_buf.len();
                    let mut tmp = vec![0u8; remain.min(64 * 1024)];
                    let n = source.read(&mut tmp).await.map_err(|e| {
                        ProtoError::Transport(format!("Reading S3 upload source failed: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    part_buf.extend_from_slice(&tmp[..n]);
                }
                if part_buf.is_empty() && part_number > 1 {
                    break;
                }

                if part_number > 10_000 {
                    return Err(ProtoError::Transport("S3 multipart upload exceeds the part limit.".into()));
                }
                let chunk_len = part_buf.len();
                let digest = sha256_hex(&part_buf);
                if checkpoint.completed_parts.contains_key(&part_number)
                    && checkpoint.completed_part_sha256.get(&part_number) == Some(&digest)
                {
                    // Only reuse a confirmed part when this retry supplies
                    // the same bytes; completion still relies on S3 ETags.
                    transferred += chunk_len as u64;
                    if let Some(cb) = progress {
                        cb(transferred, reported_total);
                    }
                } else {
                    let qp = vec![
                        ("partNumber".to_string(), part_number.to_string()),
                        ("uploadId".to_string(), checkpoint.upload_id.clone()),
                    ];
                    let resp = self
                        .send_signed(Method::PUT, Some(bucket), key, &qp, &[], part_buf)
                        .await?;
                    let status = resp.status();
                    let etag = header_text(&resp, "etag")
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string();
                    let body_txt = resp.text().await.unwrap_or_default();
                    if !status.is_success() || body_txt.contains("<Error>") {
                        return Err(parse_s3_error_xml(status, &body_txt));
                    }
                    if etag.is_empty() {
                        return Err(ProtoError::Transport(format!(
                            "S3 UploadPart {part_number} returned no ETag header."
                        )));
                    }
                    checkpoint.completed_parts.insert(part_number, etag);
                    checkpoint.completed_part_sha256.insert(part_number, digest);
                    self.cfg
                        .resume_store
                        .upsert(store_id.clone(), checkpoint.clone())
                        .await?;

                    transferred += chunk_len as u64;
                    if let Some(cb) = progress {
                        cb(transferred, reported_total);
                    }
                    limiter.consume(chunk_len).await;
                }

                verified_parts = part_number;
                if (chunk_len as u64) < part_size {
                    break;
                }
                part_number += 1;
            }
            if let Some(expected) = total_size {
                if transferred != expected {
                    return Err(ProtoError::Transport("S3 upload source size changed during multipart transfer.".to_string()));
                }
                // Also detect a growing source and let an interruptible reader
                // report cancellation before the irreversible completion.
                let mut extra = [0u8; 1];
                if source.read(&mut extra).await.map_err(|e| ProtoError::Transport(format!("Checking S3 multipart source failed: {e}")))? != 0 {
                    return Err(ProtoError::Transport("S3 upload source size changed during multipart transfer.".to_string()));
                }
            }
            checkpoint.completion_xml(verified_parts)?;
            Ok(())
        }
        .await;

        if let Err(err) = upload_res {
            if self.cfg.abort_multipart_on_error {
                if self.cfg.resume_store.vault.is_some() {
                    if let Err(abort_error) = self.abort_multipart_confirmed(bucket, key, &checkpoint.upload_id).await {
                        return Err(ProtoError::Transport(format!("{err}; {abort_error}")));
                    }
                } else {
                    self.abort_multipart(bucket, key, &checkpoint.upload_id).await;
                }
                self.cfg.resume_store.remove(&store_id).await?;
            }
            return Err(err);
        }

        let complete_xml = checkpoint.completion_xml(verified_parts)?;
        self.cfg.resume_store.persist_completion_intent(&store_id, &mut checkpoint).await?;

        let qp = vec![("uploadId".to_string(), checkpoint.upload_id.clone())];
        let headers = vec![("content-type".to_string(), "application/xml".to_string())];
        let resp = self
            .send_signed(
                Method::POST,
                Some(bucket),
                key,
                &qp,
                &headers,
                complete_xml.into_bytes(),
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() || xml.contains("<Error>") {
            return Err(ProtoError::Transport(format!("S3 multipart completion was not confirmed (HTTP {status}); destination may exist and checkpoint was retained.")));
        }
        // Preserve the checkpoint on an ambiguous success response. Do not
        // infer publication or automatically delete/abort a completed object.
        confirm_multipart_response(&xml, bucket, key)?;
        self.cfg.resume_store.remove(&store_id).await.map_err(|e| ProtoError::Transport(format!("S3 object was uploaded, but its checkpoint could not be removed: {e}")))?;
        Ok(transferred)
    }

    fn write_headers_vec(&self) -> Vec<(String, String)> {
        self.cfg
            .object_write_headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub async fn check_endpoint(&self) -> Result<(), ProtoError> {
        let resp = self
            .send_signed(Method::GET, None, "", &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if status.as_u16() == 403 {
            if reject_xxe_declarations(&xml).is_ok() {
                if let Ok(doc) = roxmltree::Document::parse(&xml) {
                    if let Some(code) = doc
                        .descendants()
                        .find(|n| n.is_element() && n.tag_name().name() == "Code")
                        .and_then(|n| n.text())
                        .map(str::trim)
                    {
                        if matches!(
                            code,
                            "SignatureDoesNotMatch"
                                | "InvalidAccessKeyId"
                                | "ExpiredToken"
                                | "InvalidToken"
                        ) {
                            return Err(parse_s3_error_xml(status, &xml));
                        }
                    }
                }
            }
            return Ok(());
        }
        if status.is_server_error() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    async fn initiate_multipart(
        &self,
        bucket: &str,
        key: &str,
        total_size: u64,
        part_size: u64,
    ) -> Result<MultipartCheckpoint, ProtoError> {
        let qp = vec![("uploads".to_string(), String::new())];
        let write_hdrs = self.write_headers_vec();
        let resp = self
            .send_signed(Method::POST, Some(bucket), key, &qp, &write_hdrs, Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        let upload_id = confirm_multipart_initiation(&xml, bucket, key)?;

        Ok(MultipartCheckpoint {
            bucket: bucket.to_string(),
            key: key.to_string(),
            upload_id,
            total_size,
            part_size,
            completed_parts: BTreeMap::new(),
            completed_part_sha256: BTreeMap::new(),
            completion_started: false,
        })
    }

    /// Runs a ListObjectsV2 listing to completion, including continuation
    /// token validation, and hands each decoded page to `consume`. Aggregation
    /// (keys versus a directory map) belongs to the caller; pagination and XML
    /// framing stay in one place.
    async fn for_each_list_objects_v2_page<F>(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        mut consume: F,
    ) -> Result<(), ProtoError>
    where
        F: FnMut(S3ListPage) -> Result<(), ProtoError>,
    {
        let mut continuation_token: Option<String> = None;
        loop {
            let mut qp = Vec::with_capacity(4);
            if let Some(delimiter) = delimiter {
                qp.push(("delimiter".to_string(), delimiter.to_string()));
                qp.push(("list-type".to_string(), "2".to_string()));
            } else {
                qp.push(("list-type".to_string(), "2".to_string()));
            }
            qp.push(("prefix".to_string(), prefix.to_string()));
            if let Some(tok) = &continuation_token {
                qp.push(("continuation-token".to_string(), tok.clone()));
            }
            let resp = self
                .send_signed(Method::GET, Some(bucket), "", &qp, &[], Vec::new())
                .await?;
            let status = resp.status();
            let xml = resp.text().await.map_err(|e| {
                ProtoError::Transport(format!("Reading S3 ListObjectsV2 XML failed: {e}"))
            })?;
            if !status.is_success() {
                return Err(parse_s3_error_xml(status, &xml));
            }
            reject_xxe_declarations(&xml)?;
            let doc = roxmltree::Document::parse(&xml).map_err(|e| {
                ProtoError::Transport(format!("Malformed S3 ListObjectsV2 XML: {e}"))
            })?;

            let mut objects = Vec::new();
            for item in doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "Contents")
            {
                let mut key = None;
                let mut size = 0u64;
                let mut mtime = 0i64;
                for child in item.children().filter(|c| c.is_element()) {
                    match child.tag_name().name() {
                        "Key" => key = Some(child.text().unwrap_or("")),
                        "Size" => {
                            size = child
                                .text()
                                .and_then(|text| text.trim().parse().ok())
                                .unwrap_or(0);
                        }
                        "LastModified" => {
                            mtime = child.text().and_then(parse_http_date).unwrap_or(0);
                        }
                        _ => {}
                    }
                }
                objects.push(S3ListedObject {
                    key: key.map(str::to_string),
                    size,
                    mtime,
                });
            }
            let common_prefixes = doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "CommonPrefixes")
                .filter_map(|cp| {
                    cp.children()
                        .find(|c| c.is_element() && c.tag_name().name() == "Prefix")
                        .and_then(|c| c.text())
                        .map(str::to_string)
                })
                .collect();
            consume(S3ListPage {
                objects,
                common_prefixes,
            })?;

            let is_truncated = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "IsTruncated")
                .and_then(|n| n.text())
                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !is_truncated {
                break;
            }
            let next_tok = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextContinuationToken")
                .and_then(|n| n.text())
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectsV2 response has no continuation token."
                            .to_string(),
                    )
                })?;
            if continuation_token.as_deref() == Some(next_tok.as_str()) {
                return Err(ProtoError::Transport(
                    "Truncated S3 ListObjectsV2 response repeated a continuation token."
                        .to_string(),
                ));
            }
            continuation_token = Some(next_tok);
        }
        Ok(())
    }

    async fn list_all_keys_with_prefix(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, ProtoError> {
        let mut keys = Vec::new();
        self.for_each_list_objects_v2_page(bucket, prefix, None, |page| {
            keys.extend(
                page.objects
                    .into_iter()
                    .filter_map(|object| object.key)
                    .filter(|key| key.starts_with(prefix)),
            );
            Ok(())
        })
        .await?;
        Ok(keys)
    }

}

#[async_trait]
impl RemoteSession for S3Session {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::S3
    }

    fn captured_upload_scope(&self) -> Option<String> {
        Some(self.cleanup_endpoint_id())
    }

    async fn pwd(&self) -> Result<String, ProtoError> {
        match &self.cfg.default_bucket {
            Some(b) => Ok(format!("/{b}")),
            None => Ok("/".to_string()),
        }
    }

    async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Ok(Some(FileEntry {
                name: "/".to_string(),
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        };
        if key.is_empty() {
            return Ok(Some(FileEntry {
                name: bucket,
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        }
        if let Some(found) = self.stat_version(remote_path, "").await? {
            return Ok(Some(found));
        }
        // Check virtual folder prefix (`key/`)
        let prefix = format!("{}/", key.trim_end_matches('/'));
        let qp = vec![
            ("list-type".to_string(), "2".to_string()),
            ("max-keys".to_string(), "1".to_string()),
            ("prefix".to_string(), prefix),
        ];
        let resp = self
            .send_signed(Method::GET, Some(&bucket), "", &qp, &[], Vec::new())
            .await?;
        if !resp.status().is_success() {
            return Err(s3_error_from_response(resp).await);
        }
        let xml = resp.text().await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 prefix lookup failed: {e}")))?;
        reject_xxe_declarations(&xml)?;
        let doc = roxmltree::Document::parse(&xml)
            .map_err(|e| ProtoError::Transport(format!("Invalid S3 prefix lookup XML: {e}")))?;
        if doc.root_element().tag_name().name() != "ListBucketResult" {
            return Err(ProtoError::Transport("Invalid S3 prefix lookup response: expected ListBucketResult.".into()));
        }
        let has_item = doc.descendants().any(|n| {
            n.is_element() && matches!(n.tag_name().name(), "Contents" | "CommonPrefixes")
        });
        if has_item {
            let leaf = key.trim_end_matches('/').rsplit('/').next().unwrap_or(&key);
            return Ok(Some(FileEntry {
                name: leaf.to_string(),
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        }
        Ok(None)
    }

    async fn list_dir(&self, remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return self.list_buckets().await;
        };
        let prefix = if raw_key.is_empty() {
            String::new()
        } else {
            format!("{}/", raw_key.trim_end_matches('/'))
        };

        let mut by_name: BTreeMap<String, FileEntry> = BTreeMap::new();
        self.for_each_list_objects_v2_page(&bucket, &prefix, Some("/"), |page| {
            for pstr in page.common_prefixes {
                let rel = pstr.strip_prefix(&prefix).unwrap_or(&pstr);
                let dname = rel.trim_end_matches('/');
                if !dname.is_empty() && !dname.contains('/') {
                    by_name.insert(
                        dname.to_string(),
                        FileEntry {
                            name: dname.to_string(),
                            size: 0,
                            is_dir: true,
                            is_symlink: false,
                            broken_link: false,
                            date: String::new(),
                            mtime: 0,
                            permissions: "drwxr-xr-x".to_string(),
                            owner: None,
                            group: None,
                        },
                    );
                }
            }

            for object in page.objects {
                let key = object.key.unwrap_or_default();
                if key == prefix {
                    continue;
                }
                let rel = key.strip_prefix(&prefix).unwrap_or(&key);
                let is_marker = rel.ends_with('/');
                let clean = rel.trim_end_matches('/');
                if clean.is_empty() || clean.contains('/') {
                    continue;
                }
                by_name.entry(clean.to_string()).or_insert(FileEntry {
                    name: clean.to_string(),
                    size: if is_marker { 0 } else { object.size },
                    is_dir: is_marker,
                    is_symlink: false,
                    broken_link: false,
                    date: format_utc_timestamp(object.mtime),
                    mtime: object.mtime,
                    permissions: if is_marker {
                        "drwxr-xr-x".to_string()
                    } else {
                        "-rw-r--r--".to_string()
                    },
                    owner: None,
                    group: None,
                });
            }
            Ok(())
        })
        .await?;
        Ok(by_name.into_values().collect())
    }

    async fn mkdir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 mkdir requires a bucket name.".to_string(),
            ));
        };
        if raw_key.is_empty() {
            // Check whether bucket already exists via HEAD /bucket
            let head = self
                .send_signed(Method::HEAD, Some(&bucket), "", &[], &[], Vec::new())
                .await?;
            if head.status().is_success() {
                return Err(ProtoError::Transport(format!(
                    "Cannot create the directory '/{bucket}': that name already exists."
                )));
            }
            if head.status().as_u16() != 404 {
                return Err(s3_error_from_response(head).await);
            }
            // CreateBucket (`PUT /bucket`), sending LocationConstraint outside us-east-1.
            let (hdrs, req_body) = if self.region.is_empty()
                || self.region.eq_ignore_ascii_case("us-east-1")
            {
                (Vec::new(), Vec::new())
            } else {
                let cfg_xml = format!(
                    "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
                    xml_escape(&self.region)
                );
                (
                    vec![("content-type".to_string(), "application/xml".to_string())],
                    cfg_xml.into_bytes(),
                )
            };
            let resp = self
                .send_signed(Method::PUT, Some(&bucket), "", &[], &hdrs, req_body)
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(s3_error_from_response(resp).await);
            }
            return Ok(());
        }
        if self.stat(remote_path).await?.is_some() {
            return Err(ProtoError::Transport(format!(
                "Cannot create the directory '{remote_path}': that name already exists."
            )));
        }
        let marker = format!("{}/", raw_key.trim_end_matches('/'));
        // The preflight is advisory: another client can publish the marker
        // after stat. Protect the exact trailing-slash key at publication.
        // This cannot reserve the distinct slashless key or the whole prefix.
        let headers = vec![("if-none-match".to_string(), "*".to_string())];
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &marker, &[], &headers, Vec::new())
            .await?;
        let status = resp.status();
        if matches!(status.as_u16(), 409 | 412) {
            return Err(ProtoError::Transport(format!(
                "Cannot create the directory '{remote_path}': the marker already exists or changed concurrently (HTTP {status})."
            )));
        }
        if status.as_u16() != 200 {
            return Err(s3_error_from_response(resp).await);
        }
        Ok(())
    }

    async fn remove_file(&self, remote_path: &str) -> Result<(), ProtoError> {
        self.remove_version(remote_path, "").await
    }

    async fn remove_dir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "Cannot remove S3 root.".to_string(),
            ));
        };
        if raw_key.is_empty() {
            return Err(ProtoError::Transport(
                "The bucket itself cannot be removed with rmdir; use 'rm -r' on its contents (or the S3 console).".to_string(),
            ));
        }
        let children = self.list_dir(remote_path).await?;
        if !children.is_empty() {
            return Err(ProtoError::Transport(format!(
                "S3 directory '{remote_path}' is not empty."
            )));
        }
        let key = format!("{}/", raw_key.trim_end_matches('/'));
        let resp = self
            .send_signed(Method::DELETE, Some(&bucket), &key, &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(s3_error_from_response(resp).await);
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let (Some(src_bucket), src_raw_key) = self.split_bucket_and_key(from)? else {
            return Err(ProtoError::Transport(
                "S3 rename source requires bucket and key.".to_string(),
            ));
        };
        let (Some(dst_bucket), dst_raw_key) = self.split_bucket_and_key(to)? else {
            return Err(ProtoError::Transport(
                "S3 rename destination requires bucket and key.".to_string(),
            ));
        };
        let src_trimmed = src_raw_key.trim_matches('/');
        let dst_trimmed = dst_raw_key.trim_matches('/');
        if src_trimmed.is_empty() || dst_trimmed.is_empty() {
            return Err(ProtoError::Transport(
                "S3 bucket roots cannot be renamed.".to_string(),
            ));
        }
        if src_bucket == dst_bucket && (src_raw_key == dst_raw_key || src_trimmed == dst_trimmed) {
            return Ok(());
        }
        // Scalar object rename when an exact key exists at `from`.
        if !src_raw_key.ends_with('/') {
            if self.stat_version(from, "").await?.is_some() {
                self.copy_file(from, to).await?;
                return self.remove_file(from).await;
            }
        }
        // Virtual folder / prefix rename (`src_trimmed/...` -> `dst_trimmed/...`):
        // copy every matching object first before removing any source key.
        let src_prefix = format!("{src_trimmed}/");
        let dst_prefix = format!("{dst_trimmed}/");
        if src_bucket == dst_bucket && dst_prefix.starts_with(&src_prefix) {
            return Err(ProtoError::Transport(format!(
                "Cannot move S3 directory '{from}' into its own subdirectory '{to}'."
            )));
        }
        let keys = self
            .list_all_keys_with_prefix(&src_bucket, &src_prefix)
            .await?;
        if keys.is_empty() {
            return Err(ProtoError::Transport(format!(
                "S3 object or directory '{from}' does not exist."
            )));
        }
        for full_src_key in &keys {
            let suffix = full_src_key.strip_prefix(&src_prefix).unwrap_or("");
            let src_obj_path = format!("/{src_bucket}/{full_src_key}");
            let dst_obj_path = format!("/{dst_bucket}/{dst_prefix}{suffix}");
            self.copy_file(&src_obj_path, &dst_obj_path).await?;
        }
        for full_src_key in &keys {
            let src_obj_path = format!("/{src_bucket}/{full_src_key}");
            self.remove_file(&src_obj_path).await?;
        }
        Ok(())
    }

    async fn copy_file(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let (Some(src_bucket), src_key) = self.split_bucket_and_key(from)? else {
            return Err(ProtoError::Transport(
                "S3 copy source requires bucket and key.".to_string(),
            ));
        };
        let (Some(dst_bucket), dst_key) = self.split_bucket_and_key(to)? else {
            return Err(ProtoError::Transport(
                "S3 copy destination requires bucket and key.".to_string(),
            ));
        };
        if src_key.is_empty() || dst_key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 copy source and destination object keys must not be empty.".to_string(),
            ));
        }
        if src_bucket == dst_bucket && src_key == dst_key {
            return Err(ProtoError::Transport(format!(
                "Cannot copy S3 object '{from}' onto itself."
            )));
        }
        let copy_source = encode_path(&format!("/{src_bucket}/{src_key}"));

        // Objects exceeding `multipart_threshold` (except `.filepart` stage renames)
        // copy via Multipart `UploadPartCopy` (`x-amz-copy-source-range`).
        if !from.ends_with(".filepart") {
            if let Ok(Some(src_info)) = self.stat_version(from, "").await {
                if src_info.size > self.cfg.multipart_threshold {
                    self.multipart_copy(&dst_bucket, &dst_key, &copy_source, src_info.size)
                        .await?;
                    return Ok(());
                }
            }
        }

        let mut headers = self.write_headers_vec();
        headers.push(("x-amz-copy-source".to_string(), copy_source));
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&dst_bucket),
                &dst_key,
                &[],
                &headers,
                Vec::new(),
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        if xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    async fn rename_no_replace(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        if from == to {
            return Err(ProtoError::Transport(
                "Source and destination paths are identical.".to_string(),
            ));
        }
        if self.stat_version(to, "").await?.is_some() {
            return Err(ProtoError::Transport(format!(
                "'{to}' already exists; the move would replace it."
            )));
        }
        // Exact-object case: one conditional copy (If-None-Match: *) refuses
        // server-side if the destination appeared after the check above.
        // Prefix renames fall through to `rename`, whose per-key copies run
        // after this same destination check.
        let (Some(src_bucket), src_key) = self.split_bucket_and_key(from)? else {
            return self.rename(from, to).await;
        };
        let (Some(dst_bucket), dst_key) = self.split_bucket_and_key(to)? else {
            return self.rename(from, to).await;
        };
        if src_key.trim_matches('/').is_empty()
            || dst_key.trim_matches('/').is_empty()
            || src_key.ends_with('/')
            || self.stat_version(from, "").await?.is_none()
        {
            return self.rename(from, to).await;
        }
        let copy_source = encode_path(&format!("/{src_bucket}/{src_key}"));
        let mut headers = self.write_headers_vec();
        headers.push(("x-amz-copy-source".to_string(), copy_source));
        headers.push(("If-None-Match".to_string(), "*".to_string()));
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&dst_bucket),
                &dst_key,
                &[],
                &headers,
                Vec::new(),
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if status.as_u16() == 412 {
            return Err(ProtoError::Transport(format!(
                "'{to}' already exists; the move would replace it."
            )));
        }
        if !status.is_success() || xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        self.remove_file(from).await
    }

    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
        crate::unsupported_symlink(ProtocolScheme::S3)
    }

    async fn chmod(&self, remote_path: &str, mode: u32) -> Result<(), ProtoError> {
        let mode_s = format!("{:04o}", mode & 0o7777);
        self.set_object_meta(remote_path, &[("sshmode", &mode_s)])
            .await
    }

    async fn set_mtime(&self, remote_path: &str, mtime: i64) -> Result<(), ProtoError> {
        let mtime_s = mtime.max(0).to_string();
        self.set_object_meta(remote_path, &[("sshmtime", &mtime_s)])
            .await
    }

    async fn checksum(&self, algorithm: &str, remote_path: &str) -> Result<String, ProtoError> {
        crate::sftp::checksum_by_download(self, algorithm, remote_path).await
    }

    async fn download(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send),
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 download requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 download object key must not be empty.".to_string(),
            ));
        }
        let mut qp = Vec::new();
        if let Some(vid) = opts.version_id.as_deref().filter(|v| !v.is_empty()) {
            qp.push(("versionId".to_string(), vid.to_string()));
        }
        let mut headers = Vec::new();
        if opts.resume_offset > 0 {
            headers.push(("range".to_string(), format!("bytes={}-", opts.resume_offset)));
        }

        let mut resp = self
            .send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new())
            .await?;
        let status = resp.status();
        let is_delete_marker = header_text(&resp, "x-amz-delete-marker")
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        if is_delete_marker || status.as_u16() == 405 {
            return Err(ProtoError::Transport(format!(
                "S3 object '{remote_path}' is a delete marker and cannot be downloaded."
            )));
        }
        if opts.resume_offset > 0 && status.as_u16() != 206 {
            return Err(s3_error_from_response(resp).await);
        }
        if !status.is_success() {
            return Err(s3_error_from_response(resp).await);
        }

        let content_len = resp.content_length().unwrap_or(0);
        let transferred = crate::stream_download_body(
            &mut resp,
            "S3",
            self.cfg.timeout.max(Duration::from_secs(60)),
            &opts,
            content_len,
            sink,
            progress,
            "S3 sink write failed",
            "S3 sink flush failed",
        )
        .await?;
        Ok(transferred)
    }

    async fn download_if_match(
        &self, remote_path: &str, etag: &str, opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send), progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if !crate::valid_strong_etag(etag) || opts.version_id.as_deref().is_some_and(str::is_empty) {
            return Err(ProtoError::Transport("S3 conditional download requires a strong ETag and a valid version ID.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 download requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 download object key must not be empty.".to_string()));
        }
        let mut headers = vec![("if-match".to_string(), etag.to_string())];
        if opts.resume_offset > 0 { headers.push(("range".to_string(), format!("bytes={}-", opts.resume_offset))); }
        let qp = opts.version_id.as_ref().map(|v| vec![("versionId".to_string(), v.clone())]).unwrap_or_default();
        let mut response = self.send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new()).await?;
        if let Some(version) = opts.version_id.as_deref() {
            if header_text(&response, "x-amz-version-id") != Some(version) {
                return Err(ProtoError::Transport("S3 conditional download returned a missing or different version ID.".to_string()));
            }
        }
        let expected_status = if opts.resume_offset > 0 { 206 } else { 200 };
        if response.status().as_u16() != expected_status {
            return Err(ProtoError::Transport(format!("Conditional S3 download was not confirmed (HTTP {}).", response.status())));
        }
        if header_text(&response, "etag") != Some(etag) {
            return Err(ProtoError::Transport("S3 conditional download returned a missing or different ETag.".to_string()));
        }
        if opts.resume_offset > 0 {
            let range = header_text(&response, "content-range").unwrap_or("");
            let (bounds, total) = range.strip_prefix("bytes ").and_then(|v| v.split_once('/')).ok_or_else(|| ProtoError::Transport("S3 returned an invalid Content-Range.".to_string()))?;
            let (start, end) = bounds.split_once('-').and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?))).ok_or_else(|| ProtoError::Transport("S3 returned an invalid Content-Range.".to_string()))?;
            let total = total.parse::<u64>().map_err(|_| ProtoError::Transport("S3 returned an invalid Content-Range total.".to_string()))?;
            if start != opts.resume_offset || end.checked_add(1) != Some(total) || start > end {
                return Err(ProtoError::Transport("S3 returned an inconsistent resume range.".to_string()));
            }
        }
        let total = opts.resume_offset.saturating_add(response.content_length().unwrap_or(0));
        let mut transferred = 0u64;
        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
        while let Some(chunk) = response.chunk().await.map_err(|e| ProtoError::Transport(format!("S3 download stream failed: {e}")))? {
            sink.write_all(&chunk).await.map_err(|e| ProtoError::Transport(format!("S3 sink write failed: {e}")))?;
            transferred = transferred.checked_add(chunk.len() as u64).ok_or_else(|| ProtoError::Transport("S3 download length overflow.".to_string()))?;
            if let Some(cb) = progress { cb(opts.resume_offset.saturating_add(transferred), total); }
            if opts.speed_kbytes_per_sec > 0 {
                sink.flush().await.map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
            }
            limiter.consume(chunk.len()).await;
        }
        sink.flush().await.map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
        Ok(transferred)
    }

    async fn verify_prefix_if_match(
        &self, remote_path: &str, etag: &str, prefix_len: u64, total_len: u64,
        prefix: &mut (dyn AsyncRead + Unpin + Send), version_id: Option<&str>, speed_kbytes_per_sec: u32,
    ) -> Result<(), ProtoError> {
        if version_id.is_some_and(str::is_empty) { return Err(ProtoError::Transport("Invalid S3 version ID.".to_string())); }
        if !crate::valid_strong_etag(etag) || prefix_len == 0 || prefix_len > total_len {
            return Err(ProtoError::Transport("Invalid S3 resume prefix or ETag.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 download requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 download object key must not be empty.".to_string()));
        }
        let headers = vec![("if-match".to_string(), etag.to_string()), ("range".to_string(), format!("bytes=0-{}", prefix_len - 1))];
        let qp = version_id.map(|v| vec![("versionId".to_string(), v.to_string())]).unwrap_or_default();
        let mut response = self.send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new()).await?;
        if let Some(version) = version_id {
            if header_text(&response, "x-amz-version-id") != Some(version) {
                return Err(ProtoError::Transport("S3 prefix verification returned a missing or different version ID.".to_string()));
            }
        }
        let received = header_text(&response, "content-range").unwrap_or("");
        crate::identity::check_prefix_range_response(
            response.status().as_u16(),
            received,
            header_text(&response, "etag"),
            etag,
            prefix_len,
            total_len,
            "S3",
        )?;
        let mut compared = 0u64;
        let mut limiter = RateLimiter::new(speed_kbytes_per_sec);
        while let Some(chunk) = response.chunk().await.map_err(|e| ProtoError::Transport(format!("S3 prefix stream failed: {e}")))? {
            limiter.consume(chunk.len()).await;
            compared = compared.checked_add(chunk.len() as u64).ok_or_else(|| ProtoError::Transport("S3 prefix length overflow.".to_string()))?;
            if compared > prefix_len { return Err(ProtoError::Transport("S3 returned too much prefix data.".to_string())); }
            let mut local = vec![0u8; chunk.len()];
            prefix.read_exact(&mut local).await.map_err(|e| ProtoError::Transport(format!("Reading local resume prefix failed: {e}")))?;
            if local.as_slice() != chunk.as_ref() { return Err(ProtoError::Transport("Local partial file does not match the remote source.".to_string())); }
        }
        if compared != prefix_len { return Err(ProtoError::Transport("S3 returned an incomplete prefix.".to_string())); }
        Ok(())
    }

    async fn upload(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if opts.append {
            return Err(ProtoError::Transport(
                "S3 objects are immutable and do not support append.".to_string(),
            ));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 upload requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 upload object key must not be empty.".to_string(),
            ));
        }

        // Checkpoints are named by endpoint and account as well as by object.
        // All vault-backed stores in this process serialize attempts, not
        // just attempts from one connection. The container file lock excludes
        // another application process from opening the same vault.
        static VAULT_UPLOAD_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
        let _vault_attempt = if self.cfg.resume_store.vault.is_some() { Some(VAULT_UPLOAD_LOCK.get_or_init(|| Mutex::new(())).lock().await) } else { None };
        let _attempt = self.cfg.resume_store.upload_lock.lock().await;
        // A changed source may now fall below the multipart threshold. Do
        // not let dispatch to ordinary PUT bypass unresolved completion intent.
        let store_id = format!("{}:{bucket}/{key}", self.cleanup_endpoint_id());
        if let Some(existing) = self.cfg.resume_store.get(&store_id).await? {
            existing.ensure_resumable()?;
        }
        let use_multipart = match total_size {
            Some(sz) => sz > self.cfg.multipart_threshold,
            None => true,
        };
        if use_multipart {
            return self
                .upload_multipart(&bucket, &key, &opts, source, total_size, progress)
                .await;
        }

        let mut payload = Vec::with_capacity(total_size.unwrap_or(0) as usize);
        source
            .read_to_end(&mut payload)
            .await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 upload source failed: {e}")))?;
        let total = payload.len() as u64;
        let write_hdrs = self.write_headers_vec();
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &key, &[], &write_hdrs, payload)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(s3_error_from_response(resp).await);
        }
        if let Some(cb) = progress {
            cb(total, total);
        }
        Ok(total)
    }

    async fn upload_exclusive(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        self.conditional_put(remote_path, opts, source, total_size, progress, "if-none-match", "*").await
    }

    async fn upload_if_match(
        &self, remote_path: &str, etag: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if !crate::valid_strong_etag(etag) {
            return Err(ProtoError::Transport("Conditional overwrite requires a single strong ETag.".to_string()));
        }
        self.conditional_put(remote_path, opts, source, total_size, progress, "if-match", etag).await
    }

    async fn s3_get_version_etag(&self, remote_path: &str, version_id: &str) -> Result<Option<String>, ProtoError> {
        if version_id.is_empty() { return Err(ProtoError::Transport("Invalid S3 version ID.".to_string())); }
        let query = [("versionId".to_string(), version_id.to_string())];
        let Some(resp) = self.head_object(remote_path, &query).await? else { return Ok(None); };
        if header_text(&resp, "x-amz-version-id") != Some(version_id) {
            return Err(ProtoError::Transport("S3 version HEAD returned a missing or different version ID.".to_string()));
        }
        Ok(header_text(&resp, "etag").map(str::to_string))
    }

    async fn s3_get_etag(&self, remote_path: &str) -> Result<Option<String>, ProtoError> {
        let resp = self.head_object(remote_path, &[]).await?;
        Ok(resp.as_ref().and_then(|resp| header_text(resp, "etag")).map(str::to_string))
    }

    async fn remove_if_match(&self, remote_path: &str, etag: &str) -> Result<(), ProtoError> {
        if !crate::valid_strong_etag(etag) {
            return Err(ProtoError::Transport("Conditional S3 DELETE requires a single strong ETag.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 DELETE requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 object key must not be empty.".to_string()));
        }
        let headers = vec![("if-match".to_string(), etag.to_string())];
        let resp = self.send_signed(Method::DELETE, Some(&bucket), &key, &[], &headers, Vec::new()).await?;
        let status = resp.status();
        if !matches!(status.as_u16(), 200 | 204) {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProtoError::Transport(format!(
                "Conditional S3 DELETE '{remote_path}' was not confirmed (HTTP {status}): {}",
                body.trim()
            )));
        }
        Ok(())
    }

    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        self.check_endpoint().await
    }

    async fn s3_list_versions(&self, remote_path: &str) -> Result<Vec<S3ObjectVersion>, ProtoError> {
        self.list_versions(remote_path).await
    }

    async fn s3_stat_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<Option<FileEntry>, ProtoError> {
        self.stat_version(remote_path, version_id).await
    }

    async fn s3_remove_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        self.remove_version(remote_path, version_id).await
    }

    async fn s3_restore_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        self.restore_version(remote_path, version_id).await
    }

    async fn close(&self) -> Result<(), ProtoError> {
        close_relay_and_jump(&self.socks_relay, &self.jump_tunnel).await;
        Ok(())
    }
}

#[cfg(test)]
mod session_token_expiry_tests {
    use zeroize::Zeroizing;

    fn config(expires_at_ms: Option<u64>) -> super::S3ConnectConfig {
        super::S3ConnectConfig {
            use_https: false,
            host: "127.0.0.1".into(),
            port: 1,
            access_key_id: "fixture-access-id".into(),
            secret_access_key: Zeroizing::new("fixture-secret".into()),
            session_token: Some(Zeroizing::new("fixture-session-token".into())),
            session_token_expires_at_ms: expires_at_ms,
            timeout: std::time::Duration::from_secs(5),
            ..Default::default()
        }
    }

    async fn endpoint_error(cfg: super::S3ConnectConfig) -> String {
        match super::S3Session::connect(cfg, None, 0).await {
            Ok(session) => match session.check_endpoint().await {
                Ok(()) => String::new(),
                Err(error) => error.to_string(),
            },
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test]
    async fn an_expired_session_token_is_refused_before_any_request() {
        // Expiry 1 ms is 1970: always past. The refusal must name the
        // expiry — send_signed returns before signing or dialing — not a
        // transport error from the closed fixture port.
        let error = endpoint_error(config(Some(1))).await;
        assert!(error.contains("The S3 session token expired at"), "{error}");
    }

    #[tokio::test]
    async fn a_live_or_unrecorded_session_token_expiry_is_not_refused_locally() {
        // Port 1 is closed, so a request allowed through fails with a
        // transport error instead. The expiry refusal must not appear.
        let future = sshboss_types::date::unix_now_ms() + 3_600_000;
        for expires_at_ms in [Some(future), None] {
            let error = endpoint_error(config(expires_at_ms)).await;
            assert!(!error.is_empty(), "the closed port must still fail the request");
            assert!(!error.contains("session token expired"), "{error}");
        }
    }

    #[test]
    fn sts_expiration_parsing_is_strict() {
        // 2026-01-15T10:30:00Z (see the SigV4 vector for the same instant).
        let epoch_ms = 1_768_473_000_000u64;
        assert_eq!(super::parse_sts_expiration("2026-01-15T10:30:00Z"), Some(epoch_ms));
        assert_eq!(super::parse_sts_expiration("2026-01-15T10:30:00.500Z"), Some(epoch_ms));
        assert_eq!(super::parse_sts_expiration("2026-01-15T12:30:00+02:00"), Some(epoch_ms));
        assert_eq!(super::parse_sts_expiration("2026-01-15T05:30:00-05:00"), Some(epoch_ms));
        for bad in [
            "",
            "2026-13-15T10:30:00Z",
            "2026-01-32T10:30:00Z",
            "2026-01-15 10:30:00",
            "15 Jan 2026",
            "2026-01-15T25:30:00Z",
            "2026-01-15T10:30:00+24:00",
            "2026-01-15T10:30:00Zjunk",
        ] {
            assert_eq!(super::parse_sts_expiration(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn expired_token_refreshes_via_sts_and_invokes_callback() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expires = sshboss_types::date::unix_now() + 3600;
        let (y, mo, d, h, mi, s) = sshboss_types::date::utc_ymdhms(expires as i64);
        let xml = format!(
            "<GetSessionTokenResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetSessionTokenResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>minted-secret</SecretAccessKey><SessionToken>minted-token</SessionToken><Expiration>{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z</Expiration></Credentials></GetSessionTokenResult></GetSessionTokenResponse>"
        );
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = String::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                request.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if request.contains("Version=2011-06-15") || request.len() > 65_536 {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                xml.len(),
                xml
            );
            sock.write_all(response.as_bytes()).await.unwrap();
            request
        });

        let seen: Arc<Mutex<Vec<(String, String, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = seen.clone();
        let mut cfg = config(Some(1)); // long expired
        cfg.token_refresh = super::S3TokenRefresh {
            mode: super::S3TokenRefreshMode::Sts,
            duration_secs: 3600,
            endpoint: Some(format!("http://127.0.0.1:{port}")),
        };
        cfg.on_credentials_refreshed = Some(Arc::new(move |cred: &super::S3RefreshedCredentials| {
            seen_cb.lock().unwrap().push((
                cred.access_key_id.clone(),
                cred.session_token.as_str().to_string(),
                cred.expires_at_ms,
            ));
        }));
        let session = super::S3Session::connect(cfg, None, 0).await.unwrap();
        assert_eq!(session.cfg.session_token.as_deref().map(|t| t.as_str()), Some("minted-token"));
        assert_eq!(session.cfg.effective_access_key_id.as_deref(), Some("ASIAEXAMPLE"));

        let request = server.await.unwrap();
        assert!(request.contains("Action=GetSessionToken"), "{request}");
        // The STS call is signed with the site's long-term base credentials
        // and scoped to the sts service, never the minted pair.
        assert!(request.contains("Credential=fixture-access-id/"), "{request}");
        assert!(request.contains("/sts/aws4_request"), "{request}");

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "ASIAEXAMPLE");
        assert_eq!(seen[0].1, "minted-token");
        assert!(seen[0].2 > sshboss_types::date::unix_now_ms());
    }

    #[tokio::test]
    async fn failed_sts_refresh_refuses_connection_instead_of_using_expired_token() {
        let mut cfg = config(Some(1)); // long expired
        cfg.token_refresh = super::S3TokenRefresh {
            mode: super::S3TokenRefreshMode::Sts,
            duration_secs: 3600,
            endpoint: Some("http://127.0.0.1:1".to_string()), // closed port
        };
        let error = match super::S3Session::connect(cfg, None, 0).await {
            Ok(_) => String::new(),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("STS"), "{error}");
    }
}

#[cfg(test)]
mod cleanup_sampling_tests {
    use sshboss_test_support::RecordVault;

    #[test]
    fn captured_upload_scope_binds_endpoint_account_and_addressing_configuration() {
        let original = super::S3ConnectConfig {
            use_https: true, host: "S3.example.invalid".into(), port: 443,
            access_key_id: "fixture-access-id".into(), ..Default::default()
        };
        let expected = super::endpoint_account_scope(&original, "region-a");
        assert_eq!(expected.len(), 64);
        assert!(expected.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut changed = original.clone();
        changed.host = original.host.to_lowercase();
        assert_eq!(super::endpoint_account_scope(&changed, "region-a"), expected);
        for field in 0..5 {
            let mut changed = original.clone();
            match field {
                0 => changed.use_https = false,
                1 => changed.host = "other.example.invalid".into(),
                2 => changed.port = 8443,
                3 => changed.path_style = !changed.path_style,
                _ => changed.access_key_id = "different-account-id".into(),
            }
            assert_ne!(super::endpoint_account_scope(&changed, "region-a"), expected);
        }
        assert_ne!(super::endpoint_account_scope(&original, "region-b"), expected);
    }

    #[tokio::test]
    async fn vault_checkpoint_roundtrip_and_lock_failure() {
        let root = tempfile::tempdir().unwrap();
        let vault = std::sync::Arc::new(RecordVault::default());
        let first = super::MultipartResumeStore::with_vault(root.path().into(), vault.clone());
        let checkpoint = super::MultipartCheckpoint { bucket: "private-bucket".into(), key: "private-key".into(), upload_id: "upload-secret".into(), total_size: 42, part_size: 8, completed_parts: Default::default(), completed_part_sha256: Default::default(), completion_started: false };
        let initiation = "<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k&amp;x</Key><UploadId>owned-id</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(super::confirm_multipart_initiation(initiation, "b", "k&x").unwrap(), "owned-id");
        assert!(super::confirm_multipart_initiation(initiation, "other", "k&x").is_err());
        assert!(super::confirm_multipart_initiation(initiation, "b", "other").is_err());
        for field in ["Bucket", "Key", "UploadId"] {
            let duplicate = initiation.replace("</InitiateMultipartUploadResult>",
                &format!("<{field}>other</{field}></InitiateMultipartUploadResult>"));
            assert!(super::confirm_multipart_initiation(&duplicate, "b", "k&x").is_err());
        }
        for replacement in ["", " ", " owned-id ", "<nested>owned-id</nested>"] {
            let invalid = initiation.replace("owned-id", replacement);
            assert!(super::confirm_multipart_initiation(&invalid, "b", "k&x").is_err());
        }
        let wrapped = format!("<Wrapper>{initiation}</Wrapper>");
        assert!(super::confirm_multipart_initiation(&wrapped, "b", "k&x").is_err());
        assert!(super::confirm_multipart_initiation("not XML", "b", "k&x").is_err());
        let confirmed = "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k&amp;x</Key><ETag>etag</ETag></CompleteMultipartUploadResult>";
        assert!(super::confirm_multipart_response(confirmed, "b", "k&x").is_ok());
        assert!(super::confirm_multipart_response(confirmed, "other", "k&x").is_err());
        assert!(super::confirm_multipart_response(confirmed, "b", "other").is_err());
        for replacement in ["<Bucket>b</Bucket><Bucket>other</Bucket>",
            "<Bucket>b</Bucket><Bucket>b</Bucket>", "<Bucket><Nested>b</Nested></Bucket>"] {
            let ambiguous = confirmed.replace("<Bucket>b</Bucket>", replacement);
            assert!(super::confirm_multipart_response(&ambiguous, "b", "k&x").is_err());
        }

        for body in ["", "<unrelated/>", "<Error><Code>InternalError</Code></Error>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key></CompleteMultipartUploadResult>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag> </ETag></CompleteMultipartUploadResult>"] {
            assert!(super::confirm_multipart_response(body, "b", "k").is_err());
        }
        assert!(checkpoint.ensure_resumable().is_ok());
        let mut pending = checkpoint.clone();
        first.persist_completion_intent("pending", &mut pending).await.unwrap();
        let persisted = first.get("pending").await.unwrap().unwrap();
        assert!(persisted.ensure_resumable().is_err());
        let mut manifest = checkpoint.clone();
        assert!(manifest.completion_xml(0).is_err());
        assert!(manifest.completion_xml(10_001).is_err());
        manifest.completed_parts.insert(1, "\"part&one\"".into());
        let xml = manifest.completion_xml(1).unwrap();
        assert!(xml.contains("&amp;"));
        assert!(manifest.completion_xml(2).is_err());
        manifest.completed_parts.insert(3, "extra".into());
        assert!(manifest.completion_xml(1).is_err());
        assert!(manifest.completion_xml(2).is_err());
        manifest.completed_parts.remove(&3);
        manifest.completed_parts.insert(1, " ".into());
        assert!(manifest.completion_xml(1).is_err());
        // Matching map length is not enough: zero-based or shifted part sets
        // must not be sent to CompleteMultipartUpload either.
        manifest.completed_parts.clear();
        manifest.completed_parts.insert(0, "zero".into());
        assert!(manifest.completion_xml(1).is_err());
        manifest.completed_parts.clear();
        manifest.completed_parts.insert(2, "shifted".into());
        assert!(manifest.completion_xml(1).is_err());
        manifest.completed_parts.clear();
        for number in 1..=10_000 {
            manifest.completed_parts.insert(number, "confirmed".into());
        }
        assert!(manifest.completion_xml(10_000).is_ok());
        manifest.completed_parts.insert(10_001, "overflow".into());
        assert!(manifest.completion_xml(10_000).is_err());

        first.upsert("target".into(), checkpoint.clone()).await.unwrap();
        let second = super::MultipartResumeStore::with_vault(root.path().into(), vault.clone());
        assert_eq!(second.get("target").await.unwrap(), Some(checkpoint.clone()));
        vault.locked.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(second.get("target").await.is_err());
        assert!(second.remove("target").await.is_err());
        // No completion request may follow an intent that was not persisted.
        assert!(second.persist_completion_intent("target", &mut checkpoint.clone()).await.is_err());
        vault.locked.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(second.get("target").await.unwrap(), Some(checkpoint));
        second.remove("target").await.unwrap();
        assert_eq!(first.get("target").await.unwrap(), None);
    }

    #[test]
    fn vault_cleanup_record_keeps_ownership_lock_and_reuses_tombstone() {
        let root = tempfile::tempdir().unwrap();
        let vault = std::sync::Arc::new(RecordVault::default());
        let cleanup = super::ConditionalCleanup { config_dir: root.path().into(), vault: vault.clone() };
        let record = super::ConditionalUploadRecord { endpoint: "endpoint".into(), bucket: "private-bucket".into(), key: "private-key".into(), upload_id: "private-id".into() };
        let journal = super::ConditionalUploadJournal::create(&cleanup, &record).unwrap();
        let path = cleanup.lock_path(journal.domain.strip_prefix(super::CLEANUP_DOMAIN).unwrap());
        assert_eq!(journal._owner.metadata().unwrap().len(), 0);
        assert!(super::try_open_journal(&path).is_none());
        assert_eq!(vault.records.lock().unwrap().len(), 1);
        journal.mark_resolved().unwrap();
        drop(journal);
        assert!(vault.records.lock().unwrap().is_empty());
        let other = super::ConditionalUploadJournal::create(&cleanup, &record).unwrap();
        assert_eq!(cleanup.lock_path(other.domain.strip_prefix(super::CLEANUP_DOMAIN).unwrap()), path);
        drop(other);
        // Parallel tests calling `Command::spawn` briefly hold inherited `FD_CLOEXEC`
        // descriptors between `fork()` and `execve()`, so allow a brief window.
        let reopened = (0..50).find_map(|_| {
            super::try_open_journal(&path).or_else(|| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                None
            })
        });
        assert!(reopened.is_some());
        assert_eq!(vault.records.lock().unwrap().len(), 1);
    }

    use super::sample_cleanup_record;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn journal_lock_released_after_process_termination() {
        const CHILD_PATH: &str = "SSHBOSS_TEST_JOURNAL_LOCK_CHILD";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = std::path::PathBuf::from(path);
            let _locked = super::try_open_journal(&path).expect("child could not lock journal");
            std::fs::write(path.with_extension("ready"), b"ready").unwrap();
            loop { std::thread::sleep(std::time::Duration::from_secs(1)); }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload-test.lock");
        std::fs::write(&path, b"record").unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("s3::cleanup_sampling_tests::journal_lock_released_after_process_termination")
            .env(CHILD_PATH, &path).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .spawn().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !path.with_extension("ready").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let ready = path.with_extension("ready").exists();
        let locked = ready && super::try_open_journal(&path).is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(ready, "child did not acquire the journal lock");
        assert!(locked, "another process could open the active journal");
        assert!(super::try_open_journal(&path).is_some(), "OS did not release the lock after process termination");
    }

    #[test]
    fn journal_rejects_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let path = dir.path().join("upload-hardlink.lock");
        std::fs::write(&target, b"unrelated").unwrap();
        // FAT, exFAT and some network shares cannot hard-link; the journal is
        // then still refused for not being a regular file elsewhere, so the
        // case has nothing to assert on such a volume.
        if std::fs::hard_link(&target, &path).is_err() {
            return;
        }
        assert!(super::try_open_journal(&path).is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"unrelated");
    }

    #[test]
    fn journal_rejects_fifo_without_blocking() {
        // A FIFO is a special file; creating one is a platform operation
        // (Windows has no equivalent), so the fixture comes from the platform
        // crate. If the platform cannot make one, the behaviour it guards
        // cannot exist there and the test has nothing to assert.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload-fifo.lock");
        match sshboss_platform::create_fifo_fixture(&path) {
            Ok(()) => assert!(super::try_open_journal(&path).is_none()),
            Err(sshboss_platform::PlatformError::Unsupported(_)) => {}
            Err(error) => panic!("cannot create FIFO fixture: {error}"),
        }
    }

    #[test]
    fn bounded_sampling_can_reach_later_records() {
        let mut rng = StdRng::seed_from_u64(9);
        let mut reached = [false; 20];
        for _ in 0..256 {
            let mut sample = Vec::new();
            for item in 0..reached.len() {
                sample_cleanup_record(&mut sample, item, item + 1, &mut rng);
            }
            assert_eq!(sample.len(), 4);
            for item in sample { reached[item] = true; }
        }
        assert!(reached.into_iter().all(|item| item));
    }
}

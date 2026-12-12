//! Pure-Rust loopback Amazon S3 HTTPS server (`S3TestServer`) replacing
//! `source/linux/tests/TestS3Server.py` and `source/linux/tests/fixtures/s3-server-*.pem`.
//!
//! Independently re-derives AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over
//! the canonical request without sharing client signing code, serves TLS via
//! `generate_test_tls_pki`, and implements buckets, `ListObjectsV2`,
//! `ListObjectVersions`, versioned `GET`/`HEAD`/`PUT`/`DELETE`, `CopyObject`,
//! `MultipartUpload` + `UploadPartCopy`, byte ranges, and `/__test__/*`
//! fault-injection endpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::generate_test_tls_pki;
use crate::http1::{
    format_http_date, format_iso8601_millis, now_unix_f64, parse_query_map, percent_decode,
    read_http1_request, uri_encode, write_http1_response, xml_escape, Http1Request, Http1Response,
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3ServerConfig {
    pub port: u16,
    pub access_key: String,
    pub secret_key: String,
    pub seed_photos: bool,
    pub drop_next_get: String,
    pub drop_every_get: String,
    pub drop_delete: String,
    pub get_delay: Duration,
    pub part_delay: Duration,
}

impl Default for S3ServerConfig {
    fn default() -> Self {
        Self {
            port: 0,
            access_key: "AKIDTEST".to_string(),
            secret_key: "testsecret42".to_string(),
            seed_photos: false,
            drop_next_get: String::new(),
            drop_every_get: String::new(),
            drop_delete: String::new(),
            get_delay: Duration::ZERO,
            part_delay: Duration::ZERO,
        }
    }
}

impl S3ServerConfig {
    pub fn from_env() -> Self {
        let get_delay_secs = std::env::var("SSHBOSS_TEST_GET_DELAY")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        let part_delay_secs = std::env::var("SSHBOSS_TEST_PART_DELAY")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        Self {
            port: std::env::var("SSHBOSS_TEST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            access_key: std::env::var("SSHBOSS_TEST_ACCESS")
                .unwrap_or_else(|_| "AKIDTEST".to_string()),
            secret_key: std::env::var("SSHBOSS_TEST_SECRET")
                .unwrap_or_else(|_| "testsecret42".to_string()),
            seed_photos: std::env::var("SSHBOSS_TEST_SEED").as_deref() == Ok("1"),
            drop_next_get: std::env::var("SSHBOSS_TEST_DROP_ONCE").unwrap_or_default(),
            drop_every_get: std::env::var("SSHBOSS_TEST_DROP_EVERY").unwrap_or_default(),
            drop_delete: std::env::var("SSHBOSS_TEST_DROP_DELETE").unwrap_or_default(),
            get_delay: if get_delay_secs > 0.0 {
                Duration::from_secs_f64(get_delay_secs)
            } else {
                Duration::ZERO
            },
            part_delay: if part_delay_secs > 0.0 {
                Duration::from_secs_f64(part_delay_secs)
            } else {
                Duration::ZERO
            },
        }
    }
}

#[derive(Debug, Clone)]
struct VersionRecord {
    version_id: String,
    data: Vec<u8>,
    mtime: f64,
    delete_marker: bool,
}

#[derive(Debug, Clone)]
struct MultipartUpload {
    bucket: String,
    key: String,
    parts: BTreeMap<u32, (Vec<u8>, String)>,
    headers: BTreeMap<String, String>,
}

struct S3Store {
    buckets: BTreeMap<String, f64>,
    objects: BTreeMap<(String, String), (Vec<u8>, f64)>,
    versions: BTreeMap<(String, String), Vec<VersionRecord>>,
    next_version_id: u64,
    list_pagination_fault: String,
    version_pagination_fault: String,
    object_headers: BTreeMap<String, BTreeMap<String, String>>,
    request_payers: Vec<String>,
    abort_fail_once: HashSet<String>,
    uploads: BTreeMap<String, MultipartUpload>,
    next_upload_id: u64,
    multipart_history: Vec<Value>,
    copy_count: u64,
    embedded_errors: HashSet<String>,
    drop_next_get: String,
    drop_every_get: String,
    drop_delete: String,
}

impl S3Store {
    fn new(cfg: &S3ServerConfig) -> Self {
        let mut s = Self {
            buckets: BTreeMap::new(),
            objects: BTreeMap::new(),
            versions: BTreeMap::new(),
            next_version_id: 1,
            list_pagination_fault: String::new(),
            version_pagination_fault: String::new(),
            object_headers: BTreeMap::new(),
            request_payers: Vec::new(),
            abort_fail_once: HashSet::new(),
            uploads: BTreeMap::new(),
            next_upload_id: 1,
            multipart_history: Vec::new(),
            copy_count: 0,
            embedded_errors: HashSet::new(),
            drop_next_get: cfg.drop_next_get.clone(),
            drop_every_get: cfg.drop_every_get.clone(),
            drop_delete: cfg.drop_delete.clone(),
        };
        if cfg.seed_photos {
            let now = now_unix_f64();
            s.put("photos", "seed.txt", b"S3 verified download".to_vec(), now);
            s.put("photos", "slow.bin", vec![b's'; 4 * 1024 * 1024], now);
        }
        s
    }

    fn ensure_bucket(&mut self, bucket: &str, epoch: f64) {
        self.buckets.entry(bucket.to_string()).or_insert(epoch);
    }

    fn new_version_id(&mut self) -> String {
        let id = format!("v{}+/%&=?", self.next_version_id);
        self.next_version_id += 1;
        id
    }

    fn put(&mut self, bucket: &str, key: &str, data: Vec<u8>, epoch: f64) -> String {
        self.ensure_bucket(bucket, epoch);
        let version_id = self.new_version_id();
        self.versions
            .entry((bucket.to_string(), key.to_string()))
            .or_default()
            .push(VersionRecord {
                version_id: version_id.clone(),
                data: data.clone(),
                mtime: epoch,
                delete_marker: false,
            });
        self.objects
            .insert((bucket.to_string(), key.to_string()), (data, epoch));
        version_id
    }

    fn get(&self, bucket: &str, key: &str) -> Option<(Vec<u8>, f64)> {
        self.objects
            .get(&(bucket.to_string(), key.to_string()))
            .cloned()
    }

    fn get_version(&self, bucket: &str, key: &str, version_id: &str) -> Option<VersionRecord> {
        self.versions
            .get(&(bucket.to_string(), key.to_string()))?
            .iter()
            .rev()
            .find(|r| r.version_id == version_id)
            .cloned()
    }

    fn delete_version(&mut self, bucket: &str, key: &str, version_id: &str) -> bool {
        let pair = (bucket.to_string(), key.to_string());
        let Some(records) = self.versions.get_mut(&pair) else {
            return false;
        };
        let Some(idx) = records.iter().position(|r| r.version_id == version_id) else {
            return false;
        };
        records.remove(idx);
        if let Some(latest) = records.last().cloned() {
            if latest.delete_marker {
                self.objects.remove(&pair);
            } else {
                self.objects.insert(pair, (latest.data, latest.mtime));
            }
        } else {
            self.versions.remove(&pair);
            self.objects.remove(&pair);
        }
        true
    }

    fn delete_unversioned(&mut self, bucket: &str, key: &str, epoch: f64) -> String {
        self.ensure_bucket(bucket, epoch);
        let version_id = self.new_version_id();
        let pair = (bucket.to_string(), key.to_string());
        self.versions.entry(pair.clone()).or_default().push(VersionRecord {
            version_id: version_id.clone(),
            data: Vec::new(),
            mtime: epoch,
            delete_marker: true,
        });
        self.objects.remove(&pair);
        version_id
    }

    fn keys_of(&self, bucket: &str) -> Vec<String> {
        self.objects
            .keys()
            .filter(|(b, _)| b == bucket)
            .map(|(_, k)| k.clone())
            .collect()
    }

    fn state_json(&self) -> Value {
        let active_ids: Vec<String> = self.uploads.keys().cloned().collect();
        json!({
            "active_uploads": self.uploads.len(),
            "active_upload_ids": active_ids,
            "multipart_history": self.multipart_history,
            "copy_count": self.copy_count,
            "object_headers": self.object_headers,
            "request_payers": self.request_payers,
        })
    }
}

struct S3Shared {
    cfg: S3ServerConfig,
    store: Mutex<S3Store>,
}

pub struct S3TestServer {
    port: u16,
    ca_cert_pem: Vec<u8>,
    shared: Arc<S3Shared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl S3TestServer {
    pub async fn start(cfg: S3ServerConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build S3TestServer runtime");
        let pki = generate_test_tls_pki(0x11);
        let acceptor = TlsAcceptor::from(Arc::clone(&pki.server_config));
        let bind_port = cfg.port;
        let shared = Arc::new(S3Shared {
            store: Mutex::new(S3Store::new(&cfg)),
            cfg,
        });
        let loop_shared = Arc::clone(&shared);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        rt.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", bind_port))
                .await
                .expect("bind S3TestServer");
            let port = listener.local_addr().expect("s3 local_addr").port();
            let _ = ready_tx.send(port);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let conn_shared = Arc::clone(&loop_shared);
                        tokio::spawn(async move {
                            if let Ok(tls) = acc.accept(tcp).await {
                                serve_s3_conn(tls, conn_shared).await;
                            }
                        });
                    }
                }
            }
        });
        let port = ready_rx.await.expect("S3TestServer ready");
        Self {
            port,
            ca_cert_pem: pki.ca_cert_pem,
            shared,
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
        let path = dir.join("s3-test-ca.pem");
        std::fs::write(&path, &self.ca_cert_pem).expect("write S3 test CA PEM");
        path
    }

    pub fn state(&self) -> Value {
        self.shared.store.lock().unwrap().state_json()
    }

    pub fn seed_unrelated_upload(&self) {
        self.shared.store.lock().unwrap().uploads.insert(
            "test-unrelated-upload".to_string(),
            MultipartUpload {
                bucket: "photos".to_string(),
                key: "multipart-abort-failure.bin".to_string(),
                parts: BTreeMap::new(),
                headers: BTreeMap::new(),
            },
        );
    }
}

impl Drop for S3TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

async fn serve_s3_conn(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<S3Shared>,
) {
    let mut buf = Vec::new();
    loop {
        let Ok(Some(req)) = read_http1_request(&mut tls, &mut buf).await else {
            break;
        };
        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        let wants_close = req.wants_close();
        let resp = handle_s3_request(req, &shared).await;
        let is_abrupt = matches!(
            resp,
            Http1Response::DropBeforeStatus | Http1Response::TruncateBodyAt { .. }
        );
        match write_http1_response(&mut tls, is_head, resp).await {
            Ok(true) => {
                if is_abrupt {
                    // Drop the raw TCP socket directly without sending TLS close_notify!
                    let (tcp, _) = tls.into_inner();
                    drop(tcp);
                }
                break;
            }
            Err(_) => break,
            Ok(false) if wants_close => break,
            Ok(false) => {}
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn sha256_hex32(data: &[u8]) -> String {
    let full = sha256_hex(data);
    full[..32].to_string()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn signing_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> [u8; 32] {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn canonical_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let (name, val) = part.split_once('=').unwrap_or((part, ""));
            (
                uri_encode(&percent_decode(name), false),
                uri_encode(&percent_decode(val), false),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_path(raw_path: &str) -> String {
    let decoded = percent_decode(raw_path);
    decoded
        .split('/')
        .map(|seg| uri_encode(seg, false))
        .collect::<Vec<_>>()
        .join("/")
}

fn verify_sigv4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    cfg: &S3ServerConfig,
) -> Result<(), (&'static str, String)> {
    let auth = headers.get("authorization").map(String::as_str).unwrap_or("");
    let auth_re = Regex::new(
        r"^AWS4-HMAC-SHA256\s+Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})$",
    )
    .unwrap();
    let Some(caps) = auth_re.captures(auth) else {
        let shown: String = auth.chars().take(80).collect();
        return Err((
            "InvalidRequest",
            format!(
                "The request is not signed with AWS Signature Version 4 (Authorization: {}).",
                if shown.is_empty() { "<absent>" } else { &shown }
            ),
        ));
    };
    let access = &caps[1];
    let date_stamp = &caps[2];
    let region = &caps[3];
    let service = &caps[4];
    let signed_raw = &caps[5];
    let signature = &caps[6];

    if access != cfg.access_key {
        return Err((
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.".to_string(),
        ));
    }
    for required in ["x-amz-date", "x-amz-content-sha256"] {
        if !headers.contains_key(required) {
            return Err((
                "MissingSecurityHeader",
                format!("Your request is missing the required header {required}."),
            ));
        }
    }

    let payload_hash = &headers["x-amz-content-sha256"];
    if payload_hash != "UNSIGNED-PAYLOAD" {
        let computed = sha256_hex(body);
        if payload_hash.as_bytes().ct_eq(computed.as_bytes()).unwrap_u8() == 0 {
            return Err((
                "XAmzContentSHA256Mismatch",
                "The provided 'x-amz-content-sha256' header does not match what was computed."
                    .to_string(),
            ));
        }
    }

    let signed_names: Vec<&str> = signed_raw.split(';').map(str::trim).collect();
    let mut canonical_headers = String::new();
    for name in &signed_names {
        let Some(raw_val) = headers.get(*name) else {
            return Err((
                "SignatureDoesNotMatch",
                format!("The signature does not match the signed header '{name}'."),
            ));
        };
        let norm_val = raw_val.split_whitespace().collect::<Vec<_>>().join(" ");
        canonical_headers.push_str(&format!("{name}:{norm_val}\n"));
    }

    let canonical_req = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{}\n{payload_hash}",
        canonical_path(raw_path),
        canonical_query(raw_query),
        signed_names.join(";")
    );
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        headers["x-amz-date"],
        sha256_hex(canonical_req.as_bytes())
    );
    let key = signing_key(&cfg.secret_key, date_stamp, region, service);
    let expected: String = hmac_sha256(&key, to_sign.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if expected.as_bytes().ct_eq(signature.as_bytes()).unwrap_u8() == 0 {
        return Err((
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided. Check your key and signing method."
                .to_string(),
        ));
    }
    Ok(())
}

fn xml_response(status: u16, xml: String) -> Http1Response {
    Http1Response::simple(status, "application/xml", xml.into_bytes(), Vec::new())
}

fn error_xml_response(
    status: u16,
    code: &str,
    message: &str,
    resource: &str,
    extra: Vec<(String, String)>,
) -> Http1Response {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>test</RequestId></Error>",
        xml_escape(code),
        xml_escape(message),
        xml_escape(resource)
    );
    Http1Response::simple(status, "application/xml", body.into_bytes(), extra)
}

fn split_bucket_and_key(raw_path: &str) -> (String, String) {
    let path = percent_decode(raw_path);
    if path.is_empty() || path == "/" {
        return (String::new(), String::new());
    }
    let stripped = path.strip_prefix('/').unwrap_or(&path);
    match stripped.split_once('/') {
        Some((b, k)) => (b.to_string(), k.to_string()),
        None => (stripped.to_string(), String::new()),
    }
}

async fn handle_s3_request(req: Http1Request, shared: &S3Shared) -> Http1Response {
    let method = req.method.to_ascii_uppercase();
    let (raw_path, raw_query) = req.raw_path_and_query();
    let raw_path = raw_path.to_string();
    let raw_query = raw_query.to_string();

    if method == "GET" && raw_path.starts_with("/__test__/") {
        return handle_s3_test_control(&raw_path, &raw_query, shared);
    }

    let headers_lower: HashMap<String, String> = req
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();

    if let Err((code, msg)) = verify_sigv4(
        &method,
        &raw_path,
        &raw_query,
        &headers_lower,
        &req.body,
        &shared.cfg,
    ) {
        return error_xml_response(403, code, &msg, &req.raw_target, Vec::new());
    }

    if let Some(payer) = headers_lower.get("x-amz-request-payer") {
        shared
            .store
            .lock()
            .unwrap()
            .request_payers
            .push(payer.clone());
    }

    let (bucket, key) = split_bucket_and_key(&raw_path);
    let params = parse_query_map(&raw_query);

    match method.as_str() {
        "GET" if bucket.is_empty() && key.is_empty() => handle_list_buckets(shared),
        "GET" if key.is_empty() => {
            if params.contains_key("versions") {
                handle_list_object_versions(&bucket, &params, shared)
            } else {
                handle_list_objects(&bucket, &params, shared)
            }
        }
        "HEAD" if key.is_empty() => handle_head_bucket(&bucket, &req.raw_target, shared),
        "PUT" if key.is_empty() && req.body.is_empty() => handle_create_bucket(&bucket, shared),
        "GET" => handle_get_object(&req, &raw_path, &bucket, &key, &params, shared),
        "HEAD" => handle_head_object(&req, &bucket, &key, &params, shared),
        "PUT" if params.contains_key("uploadId") => {
            handle_put_multipart_part(&req.raw_target, &params, &headers_lower, &req.body, shared)
                .await
        }
        "PUT" => handle_put_object(&req.raw_target, &bucket, &key, &headers_lower, &req.body, shared),
        "POST" if params.contains_key("uploads") => {
            handle_initiate_multipart(&req.raw_target, &bucket, &key, &headers_lower, shared)
        }
        "POST" if params.contains_key("uploadId") => {
            handle_complete_multipart(&req.raw_target, &params, &headers_lower, &req.body, shared)
        }
        "DELETE" if params.contains_key("uploadId") => {
            handle_abort_multipart(&req.raw_target, &params, shared).await
        }
        "DELETE" => {
            handle_delete_object(&req.raw_target, &raw_path, &bucket, &key, &params, &headers_lower, shared)
        }
        _ => error_xml_response(
            405,
            "MethodNotAllowed",
            &format!("Method {method} is not allowed."),
            &req.raw_target,
            Vec::new(),
        ),
    }
}

fn handle_s3_test_control(raw_path: &str, raw_query: &str, shared: &S3Shared) -> Http1Response {
    let params = parse_query_map(raw_query);
    let mut store = shared.store.lock().unwrap();
    match raw_path {
        "/__test__/inject-error" => {
            let op = params
                .get("operation")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("");
            if !matches!(op, "copy" | "complete" | "part2") {
                return Http1Response::simple(
                    400,
                    "text/plain",
                    b"Unknown test error operation.".to_vec(),
                    Vec::new(),
                );
            }
            store.embedded_errors.insert(op.to_string());
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/inject-pagination-fault" => {
            let target = params
                .get("target")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("");
            let fault = params
                .get("fault")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("");
            if target == "objects" && matches!(fault, "repeat-token" | "missing-token") {
                store.list_pagination_fault = fault.to_string();
            } else if target == "versions"
                && matches!(fault, "repeat-marker" | "missing-version-marker")
            {
                store.version_pagination_fault = fault.to_string();
            } else {
                return Http1Response::simple(
                    400,
                    "text/plain",
                    b"Unknown pagination fault.".to_vec(),
                    Vec::new(),
                );
            }
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/seed-objects" => {
            let bucket = params
                .get("bucket")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("test-bucket");
            let count: usize = params
                .get("count")
                .and_then(|v| v.first())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if !(1..=5000).contains(&count) {
                return Http1Response::simple(
                    400,
                    "text/plain",
                    b"Invalid object count.".to_vec(),
                    Vec::new(),
                );
            }
            let now = now_unix_f64();
            store.ensure_bucket(bucket, now);
            for i in 0..count {
                store.put(
                    bucket,
                    &format!("item-{i:04}.txt"),
                    b"x".to_vec(),
                    now + i as f64,
                );
            }
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/seed-versions" => {
            let bucket = params
                .get("bucket")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("test-bucket");
            let key = params
                .get("key")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("pagination/object");
            let count: usize = params
                .get("count")
                .and_then(|v| v.first())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if !(1..=5000).contains(&count) {
                return Http1Response::simple(
                    400,
                    "text/plain",
                    b"Invalid version count.".to_vec(),
                    Vec::new(),
                );
            }
            let now = now_unix_f64();
            store.ensure_bucket(bucket, now);
            for i in 0..count {
                store.put(
                    bucket,
                    key,
                    format!("seed-{i}").into_bytes(),
                    now + i as f64,
                );
            }
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/seed-unrelated-upload" => {
            store.uploads.insert(
                "test-unrelated-upload".to_string(),
                MultipartUpload {
                    bucket: "photos".to_string(),
                    key: "multipart-abort-failure.bin".to_string(),
                    parts: BTreeMap::new(),
                    headers: BTreeMap::new(),
                },
            );
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/state" => {
            let body = serde_json::to_vec(&store.state_json()).unwrap();
            Http1Response::simple(200, "application/json", body, Vec::new())
        }
        _ => Http1Response::simple(404, "text/plain", b"Not Found".to_vec(), Vec::new()),
    }
}

fn handle_list_buckets(shared: &S3Shared) -> Http1Response {
    let store = shared.store.lock().unwrap();
    let mut entries = String::new();
    for (name, &creation) in &store.buckets {
        entries.push_str(&format!(
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            xml_escape(name),
            format_iso8601_millis(creation)
        ));
    }
    xml_response(
        200,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListAllMyBucketsResult><Owner><ID>test</ID><DisplayName>test</DisplayName></Owner><Buckets>{entries}</Buckets></ListAllMyBucketsResult>"
        ),
    )
}

fn handle_list_objects(
    bucket: &str,
    params: &HashMap<String, Vec<String>>,
    shared: &S3Shared,
) -> Http1Response {
    let store = shared.store.lock().unwrap();
    if !store.buckets.contains_key(bucket) {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
            bucket,
            Vec::new(),
        );
    }
    let prefix = params
        .get("prefix")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let delimiter = params
        .get("delimiter")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let max_keys: usize = params
        .get("max-keys")
        .and_then(|v| v.first())
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);
    let token = params
        .get("continuation-token")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let offset: usize = token.parse().unwrap_or(0);

    let mut files = Vec::new();
    let mut common = BTreeSet::new();
    for key in store.keys_of(bucket) {
        let Some(rel) = key.strip_prefix(prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        if !delimiter.is_empty() {
            if let Some((head, _)) = rel.split_once(delimiter) {
                common.insert(format!("{prefix}{head}{delimiter}"));
                continue;
            }
        }
        files.push(key);
    }
    files.sort();
    let mut entries: Vec<(bool, String)> = files.into_iter().map(|f| (true, f)).collect();
    entries.extend(common.into_iter().map(|d| (false, d)));

    let start = offset.min(entries.len());
    let end = (start + max_keys).min(entries.len());
    let page = &entries[start..end];
    let mut truncated = end < entries.len();

    let mut body = String::new();
    for (is_file, val) in page {
        if *is_file {
            let (data, mtime) = &store.objects[&(bucket.to_string(), val.clone())];
            body.push_str(&format!(
                "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
                xml_escape(val),
                format_iso8601_millis(*mtime),
                sha256_hex32(data),
                data.len()
            ));
        } else {
            body.push_str(&format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                xml_escape(val)
            ));
        }
    }

    let mut continuation = if truncated {
        format!("<NextContinuationToken>{end}</NextContinuationToken>")
    } else {
        String::new()
    };
    if store.list_pagination_fault == "missing-token" && truncated {
        continuation.clear();
    } else if store.list_pagination_fault == "repeat-token" && !token.is_empty() {
        truncated = true;
        continuation = format!(
            "<NextContinuationToken>{}</NextContinuationToken>",
            xml_escape(token)
        );
    }

    xml_response(
        200,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{max_keys}</MaxKeys><Delimiter>{}</Delimiter><IsTruncated>{}</IsTruncated>{continuation}{body}</ListBucketResult>",
            xml_escape(bucket),
            xml_escape(prefix),
            page.len(),
            xml_escape(delimiter),
            if truncated { "true" } else { "false" }
        ),
    )
}

fn handle_list_object_versions(
    bucket: &str,
    params: &HashMap<String, Vec<String>>,
    shared: &S3Shared,
) -> Http1Response {
    let store = shared.store.lock().unwrap();
    if !store.buckets.contains_key(bucket) {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
            bucket,
            Vec::new(),
        );
    }
    let prefix = params
        .get("prefix")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let key_marker = params
        .get("key-marker")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let version_marker = params
        .get("version-id-marker")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let max_keys: usize = params
        .get("max-keys")
        .and_then(|v| v.first())
        .and_then(|s| s.parse::<usize>().ok())
        .map(|n| n.max(1))
        .unwrap_or(1000);

    let mut items: Vec<(String, VersionRecord, bool)> = Vec::new();
    for ((stored_bucket, key), records) in &store.versions {
        if stored_bucket != bucket || !key.starts_with(prefix) {
            continue;
        }
        for (idx, rec) in records.iter().enumerate().rev() {
            items.push((key.clone(), rec.clone(), idx + 1 == records.len()));
        }
    }

    let mut start = 0usize;
    if !key_marker.is_empty() {
        let mut found = false;
        for (idx, (key, rec, _)) in items.iter().enumerate() {
            if key.as_str() < key_marker {
                continue;
            }
            if key.as_str() > key_marker {
                start = idx;
                found = true;
                break;
            }
            if version_marker.is_empty() {
                continue;
            }
            if rec.version_id == version_marker {
                start = idx + 1;
                found = true;
                break;
            }
        }
        if !found {
            start = items.len();
        }
    }

    let end = (start + max_keys).min(items.len());
    let page = &items[start..end];
    let mut truncated = end < items.len();

    let mut body = String::new();
    for (key, rec, latest) in page {
        let tag = if rec.delete_marker {
            "DeleteMarker"
        } else {
            "Version"
        };
        let size = if rec.delete_marker {
            String::new()
        } else {
            format!("<Size>{}</Size>", rec.data.len())
        };
        body.push_str(&format!(
            "<{tag}><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified>{size}</{tag}>",
            xml_escape(key),
            xml_escape(&rec.version_id),
            if *latest { "true" } else { "false" },
            format_iso8601_millis(rec.mtime),
        ));
    }

    let mut next_markers = if truncated {
        if let Some((last_key, last_rec, _)) = page.last() {
            format!(
                "<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker>{}</NextVersionIdMarker>",
                xml_escape(last_key),
                xml_escape(&last_rec.version_id)
            )
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    if store.version_pagination_fault == "missing-version-marker" && truncated {
        next_markers = page
            .last()
            .map(|(k, _, _)| format!("<NextKeyMarker>{}</NextKeyMarker>", xml_escape(k)))
            .unwrap_or_default();
    } else if store.version_pagination_fault == "repeat-marker" && !key_marker.is_empty() {
        truncated = true;
        next_markers = format!(
            "<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker>{}</NextVersionIdMarker>",
            xml_escape(key_marker),
            xml_escape(version_marker)
        );
    }

    xml_response(
        200,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListVersionsResult><Name>{}</Name><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker><VersionIdMarker>{}</VersionIdMarker><MaxKeys>{max_keys}</MaxKeys><IsTruncated>{}</IsTruncated>{next_markers}{body}</ListVersionsResult>",
            xml_escape(bucket),
            xml_escape(prefix),
            xml_escape(key_marker),
            xml_escape(version_marker),
            if truncated { "true" } else { "false" }
        ),
    )
}

fn handle_head_bucket(bucket: &str, resource: &str, shared: &S3Shared) -> Http1Response {
    if !shared.store.lock().unwrap().buckets.contains_key(bucket) {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
            resource,
            Vec::new(),
        );
    }
    Http1Response::empty(200, Vec::new())
}

fn handle_create_bucket(bucket: &str, shared: &S3Shared) -> Http1Response {
    shared
        .store
        .lock()
        .unwrap()
        .ensure_bucket(bucket, now_unix_f64());
    Http1Response::empty(200, vec![("ETag".to_string(), format!("\"{bucket}\""))])
}

fn lookup_object_or_version(
    store: &S3Store,
    bucket: &str,
    key: &str,
    params: &HashMap<String, Vec<String>>,
    resource: &str,
) -> Result<((Vec<u8>, f64), Option<String>), Http1Response> {
    if let Some(v_vals) = params.get("versionId") {
        let vid = v_vals.first().map(String::as_str).unwrap_or("");
        let Some(ver) = store.get_version(bucket, key, vid) else {
            return Err(error_xml_response(
                404,
                "NoSuchVersion",
                "The specified version does not exist.",
                resource,
                Vec::new(),
            ));
        };
        if ver.delete_marker {
            return Err(error_xml_response(
                405,
                "MethodNotAllowed",
                "The specified version is a delete marker.",
                resource,
                vec![
                    ("x-amz-delete-marker".to_string(), "true".to_string()),
                    ("x-amz-version-id".to_string(), vid.to_string()),
                ],
            ));
        }
        Ok(((ver.data, ver.mtime), Some(vid.to_string())))
    } else {
        match store.get(bucket, key) {
            Some(rec) => Ok((rec, None)),
            None => Err(error_xml_response(
                404,
                "NoSuchKey",
                "The specified key does not exist.",
                resource,
                Vec::new(),
            )),
        }
    }
}

fn handle_get_object(
    req: &Http1Request,
    raw_path: &str,
    bucket: &str,
    key: &str,
    params: &HashMap<String, Vec<String>>,
    shared: &S3Shared,
) -> Http1Response {
    let mut store = shared.store.lock().unwrap();
    let ((data, mtime), version_id) =
        match lookup_object_or_version(&store, bucket, key, params, &req.raw_target) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let etag = format!("\"{}\"", sha256_hex32(&data));
    let condition = req.header("if-match");
    if let Some(cond) = condition {
        if cond != etag && key != "resume-ignore.bin" {
            return error_xml_response(
                412,
                "PreconditionFailed",
                "Object changed.",
                &req.raw_target,
                Vec::new(),
            );
        }
        if key == "resume-redirect.bin" {
            return Http1Response::empty(
                307,
                vec![(
                    "Location".to_string(),
                    format!("/{bucket}/resume-redirect-target.bin"),
                )],
            );
        }
        if key == "resume-accepted.bin" {
            return Http1Response::empty(202, Vec::new());
        }
    }

    let mut common_headers = vec![
        ("Last-Modified".to_string(), format_http_date(mtime as i64)),
        ("Accept-Ranges".to_string(), "bytes".to_string()),
        ("Content-Type".to_string(), "application/octet-stream".to_string()),
    ];
    if key != "resume-noetag.bin" {
        common_headers.push(("ETag".to_string(), etag));
    }
    if let Some(vid) = version_id {
        common_headers.push(("x-amz-version-id".to_string(), vid));
    }

    let drop_every = !store.drop_every_get.is_empty() && raw_path == store.drop_every_get;

    if let Some(range_hdr) = req.header("range") {
        let range_re = Regex::new(r"^bytes=(\d+)-(\d*)$").unwrap();
        let Some(caps) = range_re.captures(range_hdr.trim()) else {
            return error_xml_response(
                416,
                "InvalidRange",
                "Malformed Range header.",
                &req.raw_target,
                Vec::new(),
            );
        };
        let start: usize = caps[1].parse().unwrap_or(usize::MAX);
        if start >= data.len() {
            return error_xml_response(
                416,
                "InvalidRange",
                "The requested range is not satisfiable.",
                &req.raw_target,
                Vec::new(),
            );
        }
        let end: usize = if caps[2].is_empty() {
            data.len() - 1
        } else {
            caps[2]
                .parse::<usize>()
                .unwrap_or(data.len() - 1)
                .min(data.len() - 1)
        };
        let sliced = data[start..=end].to_vec();
        if condition.is_some() && key == "resume-mid-change.bin" && start == 0 {
            store.put(bucket, key, vec![b'x'; data.len()], now_unix_f64());
        }
        let mut content_range = format!("bytes {start}-{end}/{}", data.len());
        if condition.is_some()
            && (key == "resume-bad-prefix.bin" || (key == "resume-bad-tail.bin" && start > 0))
        {
            content_range = format!("bytes {}-{end}/{}", start + 1, data.len());
        }
        let mut headers = vec![("Content-Range".to_string(), content_range)];
        headers.extend(common_headers);
        drop(store);
        if drop_every {
            return Http1Response::TruncateBodyAt {
                status: 206,
                headers,
                body: sliced,
                cut_bytes: 32768,
            };
        }
        return Http1Response::Normal {
            status: 206,
            headers,
            body: sliced,
            chunk_delay: if !shared.cfg.get_delay.is_zero() {
                Some(shared.cfg.get_delay)
            } else {
                None
            },
        };
    }

    let drop_once = !store.drop_next_get.is_empty() && raw_path == store.drop_next_get;
    if drop_once {
        store.drop_next_get.clear();
    }
    drop(store);

    if drop_once || drop_every {
        return Http1Response::TruncateBodyAt {
            status: 200,
            headers: common_headers,
            body: data,
            cut_bytes: 32768,
        };
    }

    Http1Response::Normal {
        status: 200,
        headers: common_headers,
        body: data,
        chunk_delay: if !shared.cfg.get_delay.is_zero() {
            Some(shared.cfg.get_delay)
        } else {
            None
        },
    }
}

fn handle_head_object(
    req: &Http1Request,
    bucket: &str,
    key: &str,
    params: &HashMap<String, Vec<String>>,
    shared: &S3Shared,
) -> Http1Response {
    let store = shared.store.lock().unwrap();
    let ((data, mtime), version_id) =
        match lookup_object_or_version(&store, bucket, key, params, &req.raw_target) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let mut headers = vec![
        ("Last-Modified".to_string(), format_http_date(mtime as i64)),
        ("Content-Type".to_string(), "application/octet-stream".to_string()),
        ("ETag".to_string(), format!("\"{}\"", sha256_hex32(&data))),
        ("Content-Length".to_string(), data.len().to_string()),
    ];
    if let Some(vid) = version_id {
        headers.push(("x-amz-version-id".to_string(), vid));
    }
    Http1Response::Normal {
        status: 200,
        headers,
        body: Vec::new(),
        chunk_delay: None,
    }
}

fn handle_put_object(
    resource: &str,
    bucket: &str,
    key: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    shared: &S3Shared,
) -> Http1Response {
    if key == "cross-s3-accepted.txt" {
        return Http1Response::empty(202, Vec::new());
    }
    if key == "cross-s3-redirect.txt" {
        return Http1Response::empty(
            307,
            vec![(
                "Location".to_string(),
                format!("/{bucket}/cross-s3-redirect-target.txt"),
            )],
        );
    }
    if key.is_empty() {
        return error_xml_response(
            400,
            "InvalidBucketName",
            "The bucket name is invalid.",
            resource,
            Vec::new(),
        );
    }

    let amz_headers: BTreeMap<String, String> = headers
        .iter()
        .filter(|(k, _)| k.starts_with("x-amz-"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let now = now_unix_f64();
    let mut store = shared.store.lock().unwrap();

    if let Some(copy_source) = headers.get("x-amz-copy-source") {
        let decoded = percent_decode(copy_source);
        let stripped = decoded.trim_start_matches('/');
        let (src_bucket, src_key) = stripped.split_once('/').unwrap_or((stripped, ""));
        let Some((src_bytes, _)) = store.get(src_bucket, src_key) else {
            return error_xml_response(
                404,
                "NoSuchKey",
                "The specified key does not exist.",
                resource,
                Vec::new(),
            );
        };
        if store.embedded_errors.remove("copy") {
            return xml_response(
                200,
                "<Error><Code>InjectedCopyError</Code><Message>Embedded copy failure.</Message></Error>"
                    .to_string(),
            );
        }
        let etag_hex = sha256_hex32(&src_bytes);
        store.put(bucket, key, src_bytes, now);
        store
            .object_headers
            .insert(format!("{bucket}/{key}"), amz_headers);
        store.copy_count += 1;
        return xml_response(
            200,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyObjectResult><ETag>{etag_hex}</ETag><LastModified>{}</LastModified></CopyObjectResult>",
                format_iso8601_millis(now)
            ),
        );
    }

    if !store.buckets.contains_key(bucket) && key.ends_with('/') {
        store.ensure_bucket(bucket, now);
    }
    if headers.get("if-none-match").map(|s| s.trim()) == Some("*")
        && store.get(bucket, key).is_some()
    {
        return error_xml_response(
            412,
            "PreconditionFailed",
            "The object already exists.",
            resource,
            Vec::new(),
        );
    }
    if let Some(if_match) = headers.get("if-match") {
        let current = store.get(bucket, key);
        let ok = current
            .as_ref()
            .is_some_and(|(d, _)| if_match.trim() == format!("\"{}\"", sha256_hex32(d)));
        if !ok {
            return error_xml_response(
                412,
                "PreconditionFailed",
                "The object has changed.",
                resource,
                Vec::new(),
            );
        }
    }

    let etag = format!("\"{}\"", sha256_hex32(body));
    store.put(bucket, key, body.to_vec(), now);
    store
        .object_headers
        .insert(format!("{bucket}/{key}"), amz_headers);
    Http1Response::empty(200, vec![("ETag".to_string(), etag)])
}

fn handle_initiate_multipart(
    resource: &str,
    bucket: &str,
    key: &str,
    headers: &HashMap<String, String>,
    shared: &S3Shared,
) -> Http1Response {
    let mut store = shared.store.lock().unwrap();
    if !store.buckets.contains_key(bucket) || key.is_empty() {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "The multipart target bucket does not exist.",
            resource,
            Vec::new(),
        );
    }
    let upload_id = format!("test-upload-{}", store.next_upload_id);
    store.next_upload_id += 1;
    let amz_headers: BTreeMap<String, String> = headers
        .iter()
        .filter(|(k, _)| k.starts_with("x-amz-"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    store.uploads.insert(
        upload_id.clone(),
        MultipartUpload {
            bucket: bucket.to_string(),
            key: key.to_string(),
            parts: BTreeMap::new(),
            headers: amz_headers,
        },
    );
    store.multipart_history.push(json!({
        "action": "initiate",
        "bucket": bucket,
        "key": key,
        "upload_id": upload_id,
    }));
    xml_response(
        200,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
            xml_escape(bucket),
            xml_escape(key),
            xml_escape(&upload_id)
        ),
    )
}

async fn handle_put_multipart_part(
    resource: &str,
    params: &HashMap<String, Vec<String>>,
    headers: &HashMap<String, String>,
    body: &[u8],
    shared: &S3Shared,
) -> Http1Response {
    let upload_id = params
        .get("uploadId")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let number: u32 = params
        .get("partNumber")
        .and_then(|v| v.first())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    {
        let mut store = shared.store.lock().unwrap();
        if !store.uploads.contains_key(upload_id) || !(1..=10000).contains(&number) {
            return error_xml_response(
                404,
                "NoSuchUpload",
                "The multipart upload or part number is invalid.",
                resource,
                Vec::new(),
            );
        }
        if number == 2 && store.embedded_errors.remove("part2") {
            return error_xml_response(
                500,
                "InternalError",
                "Injected multipart part 2 failure.",
                resource,
                Vec::new(),
            );
        }
        if let Some(copy_source) = headers.get("x-amz-copy-source") {
            let decoded = percent_decode(copy_source);
            let stripped = decoded.trim_start_matches('/');
            let (src_bucket, src_key) = stripped.split_once('/').unwrap_or((stripped, ""));
            let Some((mut src_bytes, _)) = store.get(src_bucket, src_key) else {
                return error_xml_response(
                    404,
                    "NoSuchKey",
                    "The specified key does not exist.",
                    resource,
                    Vec::new(),
                );
            };
            if let Some(range_hdr) = headers.get("x-amz-copy-source-range") {
                if !range_hdr.is_empty() {
                    let re = Regex::new(r"^bytes=(\d+)-(\d+)$").unwrap();
                    let Some(caps) = re.captures(range_hdr.trim()) else {
                        return error_xml_response(
                            400,
                            "InvalidArgument",
                            "Invalid x-amz-copy-source-range.",
                            resource,
                            Vec::new(),
                        );
                    };
                    let start: usize = caps[1].parse().unwrap_or(usize::MAX);
                    let end: usize = caps[2].parse().unwrap_or(usize::MAX);
                    if start > end || end >= src_bytes.len() {
                        return error_xml_response(
                            416,
                            "InvalidRange",
                            "Copy source range out of bounds.",
                            resource,
                            Vec::new(),
                        );
                    }
                    src_bytes = src_bytes[start..=end].to_vec();
                }
            }
            let etag = format!("\"{}\"", sha256_hex32(&src_bytes));
            let size = src_bytes.len();
            if let Some(up) = store.uploads.get_mut(upload_id) {
                up.parts.insert(number, (src_bytes, etag.clone()));
            }
            store.copy_count += 1;
            store.multipart_history.push(json!({
                "action": "copy_part",
                "part": number,
                "size": size,
                "upload_id": upload_id,
            }));
            let now = now_unix_f64();
            return xml_response(
                200,
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyPartResult><ETag>{etag}</ETag><LastModified>{}</LastModified></CopyPartResult>",
                    format_iso8601_millis(now)
                ),
            );
        }
    }

    if !shared.cfg.part_delay.is_zero() {
        tokio::time::sleep(shared.cfg.part_delay).await;
    }

    let etag = format!("\"{}\"", sha256_hex32(body));
    let mut store = shared.store.lock().unwrap();
    let Some(up) = store.uploads.get_mut(upload_id) else {
        return error_xml_response(
            404,
            "NoSuchUpload",
            "The multipart upload no longer exists.",
            resource,
            Vec::new(),
        );
    };
    up.parts.insert(number, (body.to_vec(), etag.clone()));
    store.multipart_history.push(json!({
        "action": "part",
        "part": number,
        "size": body.len(),
        "upload_id": upload_id,
    }));
    Http1Response::empty(200, vec![("ETag".to_string(), etag)])
}

fn handle_complete_multipart(
    resource: &str,
    params: &HashMap<String, Vec<String>>,
    headers: &HashMap<String, String>,
    body: &[u8],
    shared: &S3Shared,
) -> Http1Response {
    let upload_id = params
        .get("uploadId")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    let body_str = String::from_utf8_lossy(body);
    let mut store = shared.store.lock().unwrap();
    let Some(upload) = store.uploads.get(upload_id).cloned() else {
        return error_xml_response(
            404,
            "NoSuchUpload",
            "The multipart upload does not exist.",
            resource,
            Vec::new(),
        );
    };

    let Ok(doc) = roxmltree::Document::parse(&body_str) else {
        return error_xml_response(
            400,
            "MalformedXML",
            "The completion document is malformed.",
            resource,
            Vec::new(),
        );
    };
    let mut requested: Vec<(u32, String)> = Vec::new();
    for part in doc
        .root_element()
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Part")
    {
        let num = part
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "PartNumber")
            .and_then(|n| n.text())
            .and_then(|t| t.trim().parse::<u32>().ok());
        let etag = part
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "ETag")
            .and_then(|n| n.text())
            .map(str::to_string);
        match (num, etag) {
            (Some(n), Some(e)) => requested.push((n, e)),
            _ => {
                return error_xml_response(
                    400,
                    "MalformedXML",
                    "The completion document is malformed.",
                    resource,
                    Vec::new(),
                );
            }
        }
    }

    let mut sorted_req = requested.clone();
    sorted_req.sort();
    if requested.is_empty() || requested != sorted_req {
        return error_xml_response(
            400,
            "InvalidPartOrder",
            "Parts must be listed in ascending order.",
            resource,
            Vec::new(),
        );
    }

    let mut assembled = Vec::new();
    for (idx, (num, etag)) in requested.iter().enumerate() {
        let Some((bytes, stored_etag)) = upload.parts.get(num) else {
            return error_xml_response(
                400,
                "InvalidPart",
                "A completion part is missing or has a wrong ETag.",
                resource,
                Vec::new(),
            );
        };
        if stored_etag != etag {
            return error_xml_response(
                400,
                "InvalidPart",
                "A completion part is missing or has a wrong ETag.",
                resource,
                Vec::new(),
            );
        }
        if idx + 1 < requested.len() && bytes.len() < 5 * 1024 * 1024 {
            return error_xml_response(
                400,
                "EntityTooSmall",
                "A non-final multipart part is too small.",
                resource,
                Vec::new(),
            );
        }
        assembled.extend_from_slice(bytes);
    }

    if store.embedded_errors.remove("complete") {
        return xml_response(
            200,
            "<Error><Code>InjectedCompleteError</Code><Message>Embedded completion failure.</Message></Error>"
                .to_string(),
        );
    }

    let current = store.get(&upload.bucket, &upload.key);
    if headers.get("if-none-match").map(|s| s.trim()) == Some("*") && current.is_some() {
        return error_xml_response(
            412,
            "PreconditionFailed",
            "The object already exists.",
            resource,
            Vec::new(),
        );
    }
    if let Some(if_match) = headers.get("if-match") {
        let ok = current
            .as_ref()
            .is_some_and(|(d, _)| if_match.trim() == format!("\"{}\"", sha256_hex32(d)));
        if !ok {
            return error_xml_response(
                412,
                "PreconditionFailed",
                "The object has changed.",
                resource,
                Vec::new(),
            );
        }
    }

    let now = now_unix_f64();
    let total_len = assembled.len();
    let etag = format!("\"{}-{}\"", sha256_hex32(&assembled), requested.len());
    store.put(&upload.bucket, &upload.key, assembled, now);
    store
        .object_headers
        .insert(format!("{}/{}", upload.bucket, upload.key), upload.headers);
    store.uploads.remove(upload_id);
    store.multipart_history.push(json!({
        "action": "complete",
        "key": upload.key,
        "size": total_len,
        "parts": requested.len(),
        "upload_id": upload_id,
    }));

    xml_response(
        200,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
            xml_escape(&upload.bucket),
            xml_escape(&upload.key),
            xml_escape(&etag)
        ),
    )
}

async fn handle_abort_multipart(
    resource: &str,
    params: &HashMap<String, Vec<String>>,
    shared: &S3Shared,
) -> Http1Response {
    let upload_id = params
        .get("uploadId")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("");
    if upload_id == "test-other-not-found" {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "Injected unrelated 404.",
            resource,
            Vec::new(),
        );
    }

    let stall = {
        let mut store = shared.store.lock().unwrap();
        if let Some(up) = store.uploads.get(upload_id) {
            let key = up.key.clone();
            if key == "multipart-abort-stall.bin"
                && store.abort_fail_once.insert(upload_id.to_string())
            {
                true
            } else if key == "multipart-abort-failure.bin"
                && store.abort_fail_once.insert(upload_id.to_string())
            {
                return error_xml_response(
                    503,
                    "ServiceUnavailable",
                    "Injected abort failure.",
                    resource,
                    Vec::new(),
                );
            } else {
                false
            }
        } else {
            false
        }
    };

    if stall {
        tokio::time::sleep(Duration::from_secs(6)).await;
    }

    let mut store = shared.store.lock().unwrap();
    let Some(upload) = store.uploads.remove(upload_id) else {
        return error_xml_response(
            404,
            "NoSuchUpload",
            "The multipart upload does not exist.",
            resource,
            Vec::new(),
        );
    };
    store.multipart_history.push(json!({
        "action": "abort",
        "key": upload.key,
        "upload_id": upload_id,
    }));
    Http1Response::empty(204, Vec::new())
}

fn handle_delete_object(
    resource: &str,
    raw_path: &str,
    bucket: &str,
    key: &str,
    params: &HashMap<String, Vec<String>>,
    headers: &HashMap<String, String>,
    shared: &S3Shared,
) -> Http1Response {
    let mut store = shared.store.lock().unwrap();
    if !store.buckets.contains_key(bucket) {
        return error_xml_response(
            404,
            "NoSuchBucket",
            "The specified bucket does not exist.",
            resource,
            Vec::new(),
        );
    }

    if let Some(if_match) = headers.get("if-match") {
        let Some((current_data, _)) = store.get(bucket, key) else {
            return error_xml_response(
                404,
                "NoSuchKey",
                "The specified key does not exist.",
                resource,
                Vec::new(),
            );
        };
        let current_etag = format!("\"{}\"", sha256_hex32(&current_data));
        if if_match.trim() != current_etag {
            return error_xml_response(
                412,
                "PreconditionFailed",
                "The object has changed.",
                resource,
                Vec::new(),
            );
        }
        let vid = store.delete_unversioned(bucket, key, now_unix_f64());
        if !store.drop_delete.is_empty() && raw_path == store.drop_delete {
            store.drop_delete.clear();
            return Http1Response::DropBeforeStatus;
        }
        return Http1Response::empty(
            204,
            vec![
                ("x-amz-delete-marker".to_string(), "true".to_string()),
                ("x-amz-version-id".to_string(), vid),
            ],
        );
    }

    if let Some(v_vals) = params.get("versionId") {
        let vid = v_vals.first().map(String::as_str).unwrap_or("");
        if !store.delete_version(bucket, key, vid) {
            return error_xml_response(
                404,
                "NoSuchVersion",
                "The specified version does not exist.",
                resource,
                Vec::new(),
            );
        }
        if !store.drop_delete.is_empty() && raw_path == store.drop_delete {
            store.drop_delete.clear();
            return Http1Response::DropBeforeStatus;
        }
        return Http1Response::empty(
            204,
            vec![("x-amz-version-id".to_string(), vid.to_string())],
        );
    }

    let vid = store.delete_unversioned(bucket, key, now_unix_f64());
    if !store.drop_delete.is_empty() && raw_path == store.drop_delete {
        store.drop_delete.clear();
        return Http1Response::DropBeforeStatus;
    }
    Http1Response::empty(
        204,
        vec![
            ("x-amz-delete-marker".to_string(), "true".to_string()),
            ("x-amz-version-id".to_string(), vid),
        ],
    )
}

//! Pure-Rust loopback WebDAV server (`DavTestServer`) replacing
//! `source/linux/tests/TestDavServer.py`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::http1::{
    format_http_date, now_unix_secs, parse_query_map, percent_decode, read_http1_request,
    uri_encode, write_http1_response, xml_escape, Http1Request, Http1Response,
};

const USER: &str = "testuser";
const PASSWORD: &str = "testpass";

#[derive(Debug, Clone, Default)]
pub struct DavServerConfig {
    pub port: u16,
    pub no_lock: bool,
    pub no_copy: bool,
    pub lock_staging: bool,
    pub lock_replacement: bool,
    pub ignore_if_match: bool,
    pub bad_range: bool,
    pub accepted_put: bool,
    pub delete_race: bool,
    pub mkcol_responses: bool,
    pub get_delay: Duration,
    pub drop_next_get: String,
    pub drop_delete: String,
}

impl DavServerConfig {
    pub fn from_env() -> Self {
        let get_delay_secs = std::env::var("SSHBOSS_TEST_GET_DELAY")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        Self {
            port: std::env::var("SSHBOSS_TEST_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            no_lock: std::env::var("SSHBOSS_TEST_NO_LOCK").as_deref() == Ok("1"),
            no_copy: std::env::var("SSHBOSS_TEST_NO_COPY").as_deref() == Ok("1"),
            lock_staging: std::env::var("SSHBOSS_TEST_LOCK_STAGING").as_deref() == Ok("1"),
            lock_replacement: std::env::var("SSHBOSS_TEST_LOCK_REPLACEMENT").as_deref() == Ok("1"),
            ignore_if_match: std::env::var("SSHBOSS_TEST_IGNORE_IF_MATCH").as_deref() == Ok("1"),
            bad_range: std::env::var("SSHBOSS_TEST_BAD_RANGE").as_deref() == Ok("1"),
            accepted_put: std::env::var("SSHBOSS_TEST_ACCEPTED_PUT").as_deref() == Ok("1"),
            delete_race: std::env::var("SSHBOSS_TEST_DELETE_RACE").as_deref() == Ok("1"),
            mkcol_responses: std::env::var("SSHBOSS_TEST_MKCOL_RESPONSES").as_deref() == Ok("1"),
            get_delay: if get_delay_secs > 0.0 {
                Duration::from_secs_f64(get_delay_secs)
            } else {
                Duration::ZERO
            },
            drop_next_get: std::env::var("SSHBOSS_TEST_DROP_ONCE").unwrap_or_default(),
            drop_delete: std::env::var("SSHBOSS_TEST_DROP_DELETE").unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone)]
enum DavItem {
    Dir { mtime: i64 },
    File { mtime: i64, data: Vec<u8>, seq: u64 },
}

impl DavItem {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    fn mtime(&self) -> i64 {
        match self {
            Self::Dir { mtime } | Self::File { mtime, .. } => *mtime,
        }
    }
}

#[derive(Debug, Clone)]
struct LockEntry {
    token: String,
    #[allow(dead_code)]
    timeout: u64,
    #[allow(dead_code)]
    owner: String,
}

struct DavStore {
    items: BTreeMap<String, DavItem>,
    write_seq: u64,
    copy_count: u64,
    reject_next_copy: bool,
    reject_next_stage_delete: bool,
    next_stage_lock_mode: String,
    unlock_redirect_target_count: u64,
    drop_next_get: String,
    drop_delete: String,
    locks: BTreeMap<String, LockEntry>,
    properties: BTreeMap<String, BTreeMap<String, String>>,
    lock_count: u64,
    if_headers: Vec<Value>,
}

impl DavStore {
    fn new(cfg: &DavServerConfig) -> Self {
        let mut items = BTreeMap::new();
        items.insert("/".to_string(), DavItem::Dir { mtime: now_unix_secs() });
        Self {
            items,
            write_seq: 0,
            copy_count: 0,
            reject_next_copy: false,
            reject_next_stage_delete: false,
            next_stage_lock_mode: String::new(),
            unlock_redirect_target_count: 0,
            drop_next_get: cfg.drop_next_get.clone(),
            drop_delete: cfg.drop_delete.clone(),
            locks: BTreeMap::new(),
            properties: BTreeMap::new(),
            lock_count: 0,
            if_headers: Vec::new(),
        }
    }

    fn normalize(path: &str) -> String {
        let mut out = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        while out.len() > 1 && out.ends_with('/') {
            out.pop();
        }
        out
    }

    fn parent_of(path: &str) -> Option<String> {
        if path == "/" {
            return None;
        }
        match path.rsplit_once('/') {
            Some(("", _)) | None => Some("/".to_string()),
            Some((p, _)) => Some(p.to_string()),
        }
    }

    fn children_of(&self, path: &str) -> Vec<String> {
        let norm = Self::normalize(path);
        let mut out = Vec::new();
        for p in self.items.keys() {
            if p == &norm {
                continue;
            }
            if norm == "/" {
                if p.matches('/').count() == 1 {
                    out.push(p.clone());
                }
            } else if let Some(rest) = p.strip_prefix(&format!("{norm}/")) {
                if !rest.contains('/') {
                    out.push(p.clone());
                }
            }
        }
        out
    }

    fn etag_of(&self, path: &str) -> Option<String> {
        let norm = Self::normalize(path);
        let item = self.items.get(&norm)?;
        let mut digest = Sha1::new();
        match item {
            DavItem::Dir { mtime } => {
                digest.update(b"dir\0");
                digest.update(mtime.to_string().as_bytes());
                digest.update(b"\00");
                digest.update(self.children_of(&norm).join("\0").as_bytes());
            }
            DavItem::File { mtime, data, seq } => {
                digest.update(b"file\0");
                digest.update(mtime.to_string().as_bytes());
                digest.update(b"\0");
                digest.update(seq.to_string().as_bytes());
                digest.update(data);
            }
        }
        let hex: String = digest.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Some(format!("\"{hex}\""))
    }

    fn add_dir(&mut self, path: &str) -> &'static str {
        let norm = Self::normalize(path);
        if self.items.contains_key(&norm) {
            return "exists";
        }
        let Some(parent) = Self::parent_of(&norm) else {
            return "exists";
        };
        match self.items.get(&parent) {
            Some(DavItem::Dir { .. }) => {
                self.items.insert(norm, DavItem::Dir { mtime: now_unix_secs() });
                "created"
            }
            _ => "no-parent",
        }
    }

    fn add_file(&mut self, path: &str, data: Vec<u8>) -> &'static str {
        let norm = Self::normalize(path);
        let Some(parent) = Self::parent_of(&norm) else {
            return "no-parent";
        };
        if !matches!(self.items.get(&parent), Some(DavItem::Dir { .. })) {
            return "no-parent";
        }
        let existed = self.items.contains_key(&norm);
        self.write_seq += 1;
        let seq = self.write_seq;
        self.items.insert(
            norm,
            DavItem::File {
                mtime: now_unix_secs(),
                data,
                seq,
            },
        );
        if existed { "replaced" } else { "created" }
    }

    fn delete(&mut self, path: &str) -> &'static str {
        let norm = Self::normalize(path);
        let Some(item) = self.items.get(&norm) else {
            return "missing";
        };
        if item.is_dir() {
            let prefix = if norm == "/" {
                "/".to_string()
            } else {
                format!("{norm}/")
            };
            let has_children = self.items.keys().any(|p| p != &norm && p.starts_with(&prefix));
            if has_children {
                return "conflict";
            }
        }
        self.items.remove(&norm);
        "deleted"
    }

    fn copy(&mut self, src: &str, dest: &str, overwrite: bool) -> &'static str {
        let src = Self::normalize(src);
        let dest = Self::normalize(dest);
        if !self.items.contains_key(&src) {
            return "missing-source";
        }
        if dest == "/"
            || dest == src
            || dest.starts_with(&format!("{src}/"))
            || src.starts_with(&format!("{dest}/"))
        {
            return "forbidden";
        }
        let Some(parent) = Self::parent_of(&dest) else {
            return "forbidden";
        };
        if !matches!(self.items.get(&parent), Some(DavItem::Dir { .. })) {
            return "no-parent";
        }
        let replaced = self.items.contains_key(&dest);
        if replaced && !overwrite {
            return "precondition";
        }
        let src_prefix = format!("{src}/");
        let subtree: Vec<(String, DavItem)> = self
            .items
            .iter()
            .filter(|(p, _)| *p == &src || p.starts_with(&src_prefix))
            .map(|(p, v)| (p.clone(), v.clone()))
            .collect();
        if replaced {
            let dest_prefix = format!("{dest}/");
            self.items
                .retain(|p, _| p != &dest && !p.starts_with(&dest_prefix));
        }
        for (p, v) in subtree {
            let target = format!("{dest}{}", &p[src.len()..]);
            self.items.insert(target, v);
        }
        self.copy_count += 1;
        if replaced { "replaced" } else { "created" }
    }

    fn move_item(&mut self, src: &str, dest: &str, overwrite: bool) -> &'static str {
        let src = Self::normalize(src);
        let dest = Self::normalize(dest);
        if !self.items.contains_key(&src) {
            return "missing-source";
        }
        if dest == src {
            return "created";
        }
        if dest == "/" || dest.starts_with(&format!("{src}/")) {
            return "forbidden";
        }
        let Some(parent) = Self::parent_of(&dest) else {
            return "forbidden";
        };
        if !matches!(self.items.get(&parent), Some(DavItem::Dir { .. })) {
            return "no-parent";
        }
        let replaced = self.items.contains_key(&dest);
        if replaced && !overwrite {
            return "precondition";
        }
        if replaced {
            let dest_prefix = format!("{dest}/");
            self.items
                .retain(|p, _| p != &dest && !p.starts_with(&dest_prefix));
        }
        let src_prefix = format!("{src}/");
        let subtree: Vec<(String, DavItem)> = self
            .items
            .iter()
            .filter(|(p, _)| *p == &src || p.starts_with(&src_prefix))
            .map(|(p, v)| (p.clone(), v.clone()))
            .collect();
        for (p, v) in subtree {
            let target = format!("{dest}{}", &p[src.len()..]);
            self.items.remove(&p);
            self.items.insert(target, v);
        }
        if replaced { "replaced" } else { "created" }
    }

    fn lock(&mut self, path: &str, timeout: u64, owner: String) -> (&'static str, Option<String>) {
        let norm = Self::normalize(path);
        if !self.items.contains_key(&norm) {
            return ("missing", None);
        }
        if self.locks.contains_key(&norm) {
            return ("locked", None);
        }
        self.lock_count += 1;
        let token = format!("opaquelocktoken:{:08x}-0000-0000-0000-sshbossdavlock", self.lock_count);
        self.locks.insert(
            norm,
            LockEntry {
                token: token.clone(),
                timeout,
                owner,
            },
        );
        ("created", Some(token))
    }

    fn unlock(&mut self, path: &str, token: &str) -> &'static str {
        let norm = Self::normalize(path);
        let Some(entry) = self.locks.get(&norm) else {
            return "missing";
        };
        if entry.token != token {
            return "conflict";
        }
        self.locks.remove(&norm);
        "unlocked"
    }

    fn lock_owner(&self, path: &str) -> Option<&LockEntry> {
        let mut candidate = Self::normalize(path);
        loop {
            if let Some(entry) = self.locks.get(&candidate) {
                return Some(entry);
            }
            if candidate == "/" {
                return None;
            }
            candidate = Self::parent_of(&candidate)?;
        }
    }

    fn set_property(&mut self, path: &str, name: String, value: String) -> &'static str {
        let norm = Self::normalize(path);
        if !self.items.contains_key(&norm) {
            return "missing";
        }
        self.properties.entry(norm).or_default().insert(name, value);
        "set"
    }

    fn state_json(&self) -> Value {
        let locks: HashMap<String, String> = self
            .locks
            .iter()
            .map(|(k, v)| (k.clone(), v.token.clone()))
            .collect();
        let etags: BTreeMap<String, Option<String>> = self
            .items
            .keys()
            .map(|p| (p.clone(), self.etag_of(p)))
            .collect();
        json!({
            "copy_count": self.copy_count,
            "unlock_redirect_target_count": self.unlock_redirect_target_count,
            "locks": locks,
            "properties": self.properties,
            "etags": etags,
            "if_headers": self.if_headers,
        })
    }
}

struct DavShared {
    cfg: DavServerConfig,
    store: Mutex<DavStore>,
}

pub struct DavTestServer {
    port: u16,
    shared: Arc<DavShared>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl DavTestServer {
    pub async fn start(cfg: DavServerConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build DavTestServer runtime");
        let bind_port = cfg.port;
        let shared = Arc::new(DavShared {
            store: Mutex::new(DavStore::new(&cfg)),
            cfg,
        });
        let loop_shared = Arc::clone(&shared);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        rt.spawn(async move {
            let listener = TcpListener::bind(("127.0.0.1", bind_port))
                .await
                .expect("bind DavTestServer");
            let port = listener.local_addr().expect("dav local_addr").port();
            let _ = ready_tx.send(port);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let _ = stream.set_nodelay(true);
                        let conn_shared = Arc::clone(&loop_shared);
                        tokio::spawn(async move {
                            serve_dav_conn(stream, conn_shared).await;
                        });
                    }
                }
            }
        });
        let port = ready_rx.await.expect("DavTestServer ready");
        Self {
            port,
            shared,
            shutdown_tx: Some(shutdown_tx),
            rt: Some(rt),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn state(&self) -> Value {
        self.shared.store.lock().unwrap().state_json()
    }

    pub fn set_next_stage_lock(&self, mode: &str) {
        assert!(
            matches!(
                mode,
                "slow-body" | "slow-no-header" | "slow-headers" | "xml-only"
            ),
            "unknown lock mode: {mode}"
        );
        self.shared.store.lock().unwrap().next_stage_lock_mode = mode.to_string();
    }

    pub fn reject_next_stage_delete(&self) {
        self.shared.store.lock().unwrap().reject_next_stage_delete = true;
    }
}

impl Drop for DavTestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

async fn serve_dav_conn(mut stream: TcpStream, shared: Arc<DavShared>) {
    let mut buf = Vec::new();
    loop {
        let Ok(Some(req)) = read_http1_request(&mut stream, &mut buf).await else {
            break;
        };
        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        let wants_close = req.wants_close();
        let resp = handle_dav_request(req, &shared).await;
        match write_http1_response(&mut stream, is_head, resp).await {
            Ok(true) | Err(_) => break,
            Ok(false) if wants_close => break,
            Ok(false) => {}
        }
    }
}

fn etag_matches(left: &str, right: &str) -> bool {
    fn strong(mut v: &str) -> &str {
        v = v.trim();
        if v.len() >= 2 && v[..2].eq_ignore_ascii_case("W/") {
            v = v[2..].trim();
        }
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            v = &v[1..v.len() - 1];
        }
        v
    }
    strong(left) == strong(right)
}

fn basic_authorized(req: &Http1Request) -> bool {
    let expected = format!("Basic {}", BASE64.encode(format!("{USER}:{PASSWORD}")));
    req.header("authorization") == Some(expected.as_str())
}

fn unauthorized_response() -> Http1Response {
    Http1Response::empty(
        401,
        vec![(
            "WWW-Authenticate".to_string(),
            "Basic realm=\"sshboss-dav-test\"".to_string(),
        )],
    )
}

fn text_error(status: u16, msg: &str) -> Http1Response {
    Http1Response::simple(status, "text/plain", msg.as_bytes().to_vec(), Vec::new())
}

#[derive(Debug, Clone)]
enum IfCondKind {
    Token,
    Etag,
}

fn extract_if_tokens(if_header: &str) -> Vec<String> {
    let group_re = Regex::new(r"\(([^)]*)\)").unwrap();
    let tok_re = Regex::new(r"<([^>]*)>").unwrap();
    let mut out = Vec::new();
    for g in group_re.captures_iter(if_header) {
        let inner = g.get(1).map(|m| m.as_str()).unwrap_or("");
        for t in tok_re.captures_iter(inner) {
            if let Some(m) = t.get(1) {
                out.push(m.as_str().trim().to_string());
            }
        }
    }
    out
}

fn parse_precondition_lists(if_header: &str) -> Vec<Vec<(IfCondKind, String, bool)>> {
    let group_re = Regex::new(r"\(([^)]*)\)").unwrap();
    let cond_re = Regex::new(r"(Not\s+)?(<([^>]*)>|\[([^\]]*)\])").unwrap();
    let mut lists = Vec::new();
    for g in group_re.captures_iter(if_header) {
        let inner = g.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut conds = Vec::new();
        for c in cond_re.captures_iter(inner) {
            let negated = c.get(1).is_some_and(|m| !m.as_str().trim().is_empty());
            if let Some(tok) = c.get(3) {
                conds.push((IfCondKind::Token, tok.as_str().trim().to_string(), negated));
            } else if let Some(etag) = c.get(4) {
                conds.push((
                    IfCondKind::Etag,
                    etag.as_str().trim().trim_matches('"').to_string(),
                    negated,
                ));
            }
        }
        if !conds.is_empty() {
            lists.push(conds);
        }
    }
    lists
}

fn check_precondition_failed(store: &DavStore, path: &str, if_header: &str) -> bool {
    if if_header.trim().is_empty() {
        return false;
    }
    let lists = parse_precondition_lists(if_header);
    if lists.is_empty() {
        return true;
    }
    let current = store.etag_of(path);
    let held = store.lock_owner(path);
    for conds in lists {
        let mut holds_all = true;
        for (kind, value, negated) in conds {
            let mut holds = match kind {
                IfCondKind::Token => held.is_some_and(|h| h.token == value),
                IfCondKind::Etag => {
                    if value == "*" {
                        current.is_some()
                    } else {
                        current.as_deref().is_some_and(|c| etag_matches(c, &value))
                    }
                }
            };
            if negated {
                holds = !holds;
            }
            if !holds {
                holds_all = false;
                break;
            }
        }
        if holds_all {
            return false;
        }
    }
    true
}

fn is_locked_out(store: &DavStore, path: &str, if_header: &str) -> bool {
    let Some(entry) = store.lock_owner(path) else {
        return false;
    };
    let tokens = extract_if_tokens(if_header);
    !tokens.iter().any(|t| t == &entry.token)
}

fn record_if_header(store: &mut DavStore, method: &str, path: &str, if_header: &str) {
    if !if_header.trim().is_empty() {
        store.if_headers.push(json!({
            "command": method,
            "path": DavStore::normalize(path),
            "header": if_header,
        }));
    }
}

fn precondition_failed_resp() -> Http1Response {
    text_error(
        412,
        "Precondition Failed: the If header this request carries does not hold.",
    )
}

fn locked_resp() -> Http1Response {
    text_error(423, "Locked: the path is locked by another writer.")
}

fn parse_destination_path_and_netloc(dest_header: &str) -> (String, Option<String>) {
    if let Ok(parsed) = url::Url::parse(dest_header) {
        let host_port = parsed.host_str().map(|h| match parsed.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        });
        (percent_decode(parsed.path()), host_port)
    } else {
        let path_part = dest_header.split('?').next().unwrap_or(dest_header);
        (percent_decode(path_part), None)
    }
}

async fn handle_dav_request(req: Http1Request, shared: &DavShared) -> Http1Response {
    let method = req.method.to_ascii_uppercase();
    let (raw_path, raw_query) = req.raw_path_and_query();
    let raw_path = raw_path.to_string();
    let raw_query = raw_query.to_string();
    let local_path = percent_decode(&raw_path);

    if method == "OPTIONS" {
        return Http1Response::empty(
            200,
            vec![
                ("DAV".to_string(), "1".to_string()),
                (
                    "Allow".to_string(),
                    "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND, MOVE, COPY, LOCK, UNLOCK, PROPPATCH"
                        .to_string(),
                ),
            ],
        );
    }

    if (method == "GET" || method == "HEAD") && raw_path.starts_with("/__test__/") {
        return handle_test_control(&raw_path, &raw_query, shared);
    }

    if method == "POST" {
        return text_error(405, "POST is not part of this test server.");
    }

    if !basic_authorized(&req) {
        return unauthorized_response();
    }

    match method.as_str() {
        "PROPFIND" => handle_propfind(&req, &local_path, shared),
        "LOCK" => handle_lock(&req, &local_path, shared),
        "UNLOCK" => handle_unlock(&req, &local_path, shared),
        "PROPPATCH" => handle_proppatch(&req, &local_path, shared),
        "GET" | "HEAD" => handle_get(&req, &local_path, shared),
        "PUT" => handle_put(&req, &local_path, shared),
        "DELETE" => handle_delete(&req, &local_path, shared).await,
        "MKCOL" => handle_mkcol(&local_path, shared),
        "MOVE" => handle_move(&req, &local_path, shared),
        "COPY" => handle_copy(&req, &local_path, shared),
        _ => text_error(405, "Unsupported method."),
    }
}

fn handle_test_control(raw_path: &str, raw_query: &str, shared: &DavShared) -> Http1Response {
    let mut store = shared.store.lock().unwrap();
    match raw_path {
        "/__test__/reject-next-copy" => {
            store.reject_next_copy = true;
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/next-stage-lock" => {
            let params = parse_query_map(raw_query);
            let mode = params
                .get("mode")
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or("");
            if !matches!(
                mode,
                "slow-body" | "slow-no-header" | "slow-headers" | "xml-only"
            ) {
                return text_error(400, "Unknown lock mode.");
            }
            store.next_stage_lock_mode = mode.to_string();
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/reject-next-stage-delete" => {
            store.reject_next_stage_delete = true;
            Http1Response::empty(204, Vec::new())
        }
        "/__test__/state" => {
            let body = serde_json::to_vec(&store.state_json()).unwrap();
            Http1Response::simple(200, "application/json", body, Vec::new())
        }
        _ => text_error(404, "Not Found."),
    }
}

fn handle_propfind(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    let store = shared.store.lock().unwrap();
    let norm = DavStore::normalize(local_path);
    if !store.items.contains_key(&norm) {
        return text_error(404, "Not Found.");
    }
    let depth = match req.header("depth").unwrap_or("infinity") {
        "0" => "0",
        _ => "1",
    };
    let host = req.header("host").unwrap_or("127.0.0.1");
    let mut wanted = vec![norm.clone()];
    if depth != "0" {
        wanted.extend(store.children_of(&norm));
    }

    let mut responses = String::new();
    for target in wanted {
        let Some(entry) = store.items.get(&target) else {
            continue;
        };
        let mut href = format!("http://{host}{}", uri_encode(&target, true));
        if entry.is_dir() && !href.ends_with('/') {
            href.push('/');
        }
        let (type_prop, length_prop) = match entry {
            DavItem::Dir { .. } => (
                "<d:resourcetype><d:collection/></d:resourcetype>",
                "<d:getcontentlength>0</d:getcontentlength>".to_string(),
            ),
            DavItem::File { data, .. } => (
                "<d:resourcetype/>",
                format!("<d:getcontentlength>{}</d:getcontentlength>", data.len()),
            ),
        };
        let mut etag = store.etag_of(&target);
        if target == "/dav-weak-tree/weak.txt" {
            etag = etag.map(|e| format!("W/{e}"));
        }
        if target == "/dav-missing-tree/missing.txt" {
            etag = None;
        }
        let etag_prop = match etag {
            Some(e) => format!("<d:getetag>{}</d:getetag>", xml_escape(&e)),
            None => String::new(),
        };
        let mut dead = String::new();
        if let Some(props) = store.properties.get(&target) {
            for (name, value) in props {
                dead.push_str(&format!(
                    "<sshboss:{name} xmlns:sshboss=\"urn:sshboss:properties\">{}</sshboss:{name}>",
                    xml_escape(value)
                ));
            }
        }
        responses.push_str(&format!(
            "<d:response><d:href>{}</d:href><d:propstat><d:prop>{type_prop}{length_prop}{etag_prop}<d:getlastmodified>{}</d:getlastmodified>{dead}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
            xml_escape(&href),
            format_http_date(entry.mtime()),
        ));
    }

    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<d:multistatus xmlns:d=\"DAV:\">\n{responses}</d:multistatus>\n"
    );
    Http1Response::simple(207, "application/xml; charset=utf-8", body, Vec::new())
}

fn handle_lock(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    if shared.cfg.no_lock {
        return text_error(
            405,
            "Method Not Allowed: this server implements no locks or dead properties.",
        );
    }
    let body_str = String::from_utf8_lossy(&req.body);
    let mut store = shared.store.lock().unwrap();
    let mut stage_created = false;
    if shared.cfg.lock_staging
        && req.header("if-none-match") == Some("*")
        && local_path.contains("/.sshboss-lock-")
    {
        let norm = DavStore::normalize(local_path);
        if store.items.contains_key(&norm) {
            return precondition_failed_resp();
        }
        let parent_ok = DavStore::parent_of(&norm)
            .and_then(|p| store.items.get(&p))
            .is_some_and(DavItem::is_dir);
        if !parent_ok {
            return text_error(409, "The parent collection does not exist.");
        }
        store.add_file(local_path, Vec::new());
        stage_created = true;
    }

    let timeout_hdr = req.header("timeout").unwrap_or("");
    let timeout = if timeout_hdr.to_ascii_lowercase().starts_with("second-") {
        timeout_hdr
            .split_once('-')
            .and_then(|(_, n)| n.parse::<u64>().ok())
            .unwrap_or(0)
    } else {
        0
    };

    let owner = roxmltree::Document::parse(&body_str)
        .ok()
        .and_then(|doc| {
            doc.descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "owner")
                .and_then(|o| {
                    o.descendants()
                        .find(|n| n.is_element() && n.tag_name().name() == "href")
                })
                .and_then(|h| h.text())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "sshboss".to_string());

    let (status, token_opt) = store.lock(local_path, timeout, owner);
    let token = match status {
        "missing" => return text_error(404, "Not Found."),
        "locked" => return text_error(423, "Already locked."),
        _ => token_opt.unwrap(),
    };

    let body_out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:prop xmlns:d=\"DAV:\"><d:lockdiscovery><d:activelock><d:locktype><d:write/></d:locktype><d:lockscope><d:exclusive/></d:lockscope><d:depth>0</d:depth><d:timeout>Second-{timeout}</d:timeout><d:locktoken><d:href>{token}</d:href></d:locktoken></d:activelock></d:lockdiscovery></d:prop>"
    );

    let mode = if stage_created {
        std::mem::take(&mut store.next_stage_lock_mode)
    } else {
        String::new()
    };
    drop(store);

    let status_code = if stage_created { 201 } else { 200 };
    match mode.as_str() {
        "slow-headers" => Http1Response::DelayedLock {
            status: status_code,
            headers: vec![
                ("Content-Type".to_string(), "application/xml; charset=utf-8".to_string()),
                ("Lock-Token".to_string(), format!("<{token}>")),
            ],
            body: body_out.into_bytes(),
            delay_before_headers: Some(Duration::from_secs(5)),
            delay_before_body: None,
        },
        "slow-body" => Http1Response::DelayedLock {
            status: 201,
            headers: vec![
                ("Content-Type".to_string(), "application/xml; charset=utf-8".to_string()),
                ("Lock-Token".to_string(), format!("<{token}>")),
            ],
            body: body_out.into_bytes(),
            delay_before_headers: None,
            delay_before_body: Some(Duration::from_secs(5)),
        },
        "slow-no-header" => Http1Response::DelayedLock {
            status: 201,
            headers: vec![(
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            )],
            body: body_out.into_bytes(),
            delay_before_headers: None,
            delay_before_body: Some(Duration::from_secs(5)),
        },
        "xml-only" => Http1Response::simple(
            status_code,
            "application/xml; charset=utf-8",
            body_out.into_bytes(),
            Vec::new(),
        ),
        _ => Http1Response::simple(
            status_code,
            "application/xml; charset=utf-8",
            body_out.into_bytes(),
            vec![("Lock-Token".to_string(), format!("<{token}>"))],
        ),
    }
}

fn handle_unlock(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    if shared.cfg.no_lock {
        return text_error(
            405,
            "Method Not Allowed: this server implements no locks or dead properties.",
        );
    }
    if local_path == "/unlock-redirect-source" {
        return Http1Response::empty(
            307,
            vec![("Location".to_string(), "/unlock-redirect-target".to_string())],
        );
    }
    let mut store = shared.store.lock().unwrap();
    if local_path == "/unlock-redirect-target" {
        store.unlock_redirect_target_count += 1;
    }
    let token = req
        .header("lock-token")
        .unwrap_or("")
        .trim()
        .trim_matches(|c| c == '<' || c == '>');
    match store.unlock(local_path, token) {
        "unlocked" => Http1Response::empty(204, Vec::new()),
        "conflict" => text_error(409, "That is not this lock's token."),
        _ => text_error(404, "Not locked."),
    }
}

fn handle_proppatch(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    if shared.cfg.no_lock {
        return text_error(
            405,
            "Method Not Allowed: this server implements no locks or dead properties.",
        );
    }
    let body_str = String::from_utf8_lossy(&req.body);
    let if_hdr = req.header("if").unwrap_or("");
    let mut store = shared.store.lock().unwrap();
    if is_locked_out(&store, local_path, if_hdr) {
        return locked_resp();
    }

    let mut stored = Vec::new();
    if let Ok(doc) = roxmltree::Document::parse(&body_str) {
        for prop_node in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "prop")
        {
            for child in prop_node.children().filter(|n| n.is_element()) {
                let ns = child.tag_name().namespace().unwrap_or("");
                if ns.eq_ignore_ascii_case("DAV:") {
                    continue;
                }
                let name = child.tag_name().name().to_string();
                let value = child.text().unwrap_or("").to_string();
                if store.set_property(local_path, name.clone(), value) == "missing" {
                    return text_error(404, "Not Found.");
                }
                stored.push(name);
            }
        }
    }
    if stored.is_empty() {
        return text_error(400, "PROPPATCH needs one property to set.");
    }
    let href = uri_encode(&DavStore::normalize(local_path), true);
    let mut propstats = String::new();
    for name in stored {
        propstats.push_str(&format!(
            "<d:propstat><d:prop><sshboss:{name}/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
        ));
    }
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:multistatus xmlns:d=\"DAV:\" xmlns:sshboss=\"urn:sshboss:properties\"><d:response><d:href>{}</d:href>{propstats}</d:response></d:multistatus>",
        xml_escape(&href)
    );
    Http1Response::simple(207, "application/xml; charset=utf-8", xml, Vec::new())
}

fn handle_get(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    let is_get = req.method.eq_ignore_ascii_case("GET");
    let (data, mtime, tag, drop_now) = {
        let mut store = shared.store.lock().unwrap();
        let norm = DavStore::normalize(local_path);
        let Some(item) = store.items.get(&norm) else {
            return text_error(404, "Not Found.");
        };
        let DavItem::File { mtime, data, .. } = item else {
            return text_error(405, "The collection is not gettable.");
        };
        let data = data.clone();
        let mtime = *mtime;
        let tag = store.etag_of(local_path).unwrap_or_default();
        let expected = req.header("if-match").unwrap_or("").trim();
        let ignore_match = local_path == "/resume-ignore.txt" && shared.cfg.ignore_if_match;
        if !expected.is_empty() && expected != tag && !ignore_match {
            return precondition_failed_resp();
        }
        let drop_now = is_get
            && req.header("range").is_none()
            && !store.drop_next_get.is_empty()
            && local_path == store.drop_next_get;
        if drop_now {
            store.drop_next_get.clear();
        }
        (data, mtime, tag, drop_now)
    };

    let mut extra = vec![
        ("Last-Modified".to_string(), format_http_date(mtime)),
        ("Accept-Ranges".to_string(), "bytes".to_string()),
        ("ETag".to_string(), tag),
    ];

    if local_path == "/move-get-accepted.txt" {
        return Http1Response::simple(202, "application/octet-stream", data, extra);
    }
    if local_path == "/move-get-short.txt" {
        let short = data[..1.min(data.len())].to_vec();
        return Http1Response::simple(200, "application/octet-stream", short, extra);
    }

    if let Some(range_hdr) = req.header("range") {
        let range_re = Regex::new(r"^bytes=(\d+)-(\d*)$").unwrap();
        if let Some(caps) = range_re.captures(range_hdr.trim()) {
            let start: usize = caps[1].parse().unwrap_or(usize::MAX);
            if start >= data.len() {
                return text_error(416, "Range not satisfiable.");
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
            let mut content_range = format!("bytes {start}-{end}/{}", data.len());
            if local_path == "/resume-wrong-range.txt" && shared.cfg.bad_range {
                content_range = format!("bytes {}-{end}/{}", start + 1, data.len());
            }
            extra.push(("Content-Range".to_string(), content_range));
            let mut headers = vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )];
            headers.extend(extra);
            return Http1Response::Normal {
                status: 206,
                headers,
                body: sliced,
                chunk_delay: if is_get && !shared.cfg.get_delay.is_zero() {
                    Some(shared.cfg.get_delay)
                } else {
                    None
                },
            };
        }
    }

    let mut headers = vec![(
        "Content-Type".to_string(),
        "application/octet-stream".to_string(),
    )];
    headers.extend(extra);

    if drop_now {
        return Http1Response::TruncateBodyAt {
            status: 200,
            headers,
            body: data,
            cut_bytes: 32768,
        };
    }

    Http1Response::Normal {
        status: 200,
        headers,
        body: data,
        chunk_delay: if is_get && !shared.cfg.get_delay.is_zero() {
            Some(shared.cfg.get_delay)
        } else {
            None
        },
    }
}

fn handle_put(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    if local_path == "/cross-accepted.txt" && shared.cfg.accepted_put {
        return Http1Response::empty(202, Vec::new());
    }
    let if_hdr = req.header("if").unwrap_or("");
    let mut store = shared.store.lock().unwrap();
    let norm = DavStore::normalize(local_path);
    let parent_ok = DavStore::parent_of(&norm)
        .and_then(|p| store.items.get(&p))
        .is_some_and(DavItem::is_dir);
    if !parent_ok {
        return text_error(409, "The parent collection does not exist.");
    }
    record_if_header(&mut store, "PUT", local_path, if_hdr);
    if is_locked_out(&store, local_path, if_hdr) {
        return locked_resp();
    }
    if check_precondition_failed(&store, local_path, if_hdr) {
        return precondition_failed_resp();
    }
    let existed = store.items.contains_key(&norm);
    if req.header("if-none-match").unwrap_or("").trim() == "*" && existed {
        return precondition_failed_resp();
    }
    let expected = req.header("if-match").unwrap_or("").trim();
    if !expected.is_empty() && (!existed || store.etag_of(local_path).as_deref() != Some(expected)) {
        return precondition_failed_resp();
    }
    store.add_file(local_path, req.body.clone());
    Http1Response::empty(if existed { 204 } else { 201 }, Vec::new())
}

async fn handle_delete(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    let if_hdr = req.header("if").unwrap_or("").to_string();
    let expected = req.header("if-match").unwrap_or("").trim().to_string();

    {
        let mut store = shared.store.lock().unwrap();
        if !store.drop_delete.is_empty() && local_path == store.drop_delete {
            store.drop_delete.clear();
            return Http1Response::DropBeforeStatus;
        }
        if local_path.contains("/.sshboss-lock-") && store.reject_next_stage_delete {
            store.reject_next_stage_delete = false;
            return text_error(503, "Injected temporary cleanup failure.");
        }
        if local_path.contains("/.sshboss-lock-") && shared.cfg.lock_replacement {
            let norm = DavStore::normalize(local_path);
            store.locks.remove(&norm);
            store.add_file(local_path, b"replacement by another actor".to_vec());
        }
        if local_path == "/cross-delete-accepted.txt" {
            return Http1Response::empty(202, Vec::new());
        }
        record_if_header(&mut store, "DELETE", local_path, &if_hdr);
        if is_locked_out(&store, local_path, &if_hdr) {
            return locked_resp();
        }
        if check_precondition_failed(&store, local_path, &if_hdr) {
            return precondition_failed_resp();
        }
    }

    if !expected.is_empty() && local_path == "/move-delete-race.txt" && shared.cfg.delete_race {
        tokio::time::sleep(Duration::from_millis(500)).await;
        shared
            .store
            .lock()
            .unwrap()
            .add_file(local_path, b"changed before conditional delete".to_vec());
    }

    let result = {
        let mut store = shared.store.lock().unwrap();
        if !expected.is_empty() && store.etag_of(local_path).as_deref() != Some(expected.as_str()) {
            return precondition_failed_resp();
        }
        store.delete(local_path)
    };

    match result {
        "deleted" => Http1Response::empty(204, Vec::new()),
        "missing" => text_error(404, "Not Found."),
        "conflict" => text_error(409, "The collection is not empty."),
        _ => text_error(403, "Forbidden."),
    }
}

fn handle_mkcol(local_path: &str, shared: &DavShared) -> Http1Response {
    if shared.cfg.mkcol_responses {
        let trimmed = local_path.trim_end_matches('/');
        if trimmed == "/mkcol-redirect" {
            return Http1Response::empty(
                307,
                vec![("Location".to_string(), "/mkcol-target/".to_string())],
            );
        }
        if trimmed == "/mkcol-multistatus" {
            return Http1Response::empty(207, Vec::new());
        }
    }
    let result = shared.store.lock().unwrap().add_dir(local_path);
    match result {
        "created" => Http1Response::empty(201, Vec::new()),
        "exists" => text_error(405, "Already there."),
        "no-parent" => text_error(409, "The parent collection does not exist."),
        _ => text_error(403, "Forbidden."),
    }
}

fn handle_move(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    let destination = req.header("destination").unwrap_or("");
    if local_path.contains("/.sshboss-lock-") && shared.cfg.lock_staging {
        let (dest_p, _) = parse_destination_path_and_netloc(destination);
        if dest_p == "/lock-redirect.bin" {
            return Http1Response::empty(
                307,
                vec![("Location".to_string(), "/lock-other.bin".to_string())],
            );
        }
        if dest_p == "/lock-multistatus.bin" {
            return Http1Response::empty(207, Vec::new());
        }
    }
    if local_path == "/rename-redirect.txt" {
        return Http1Response::empty(
            307,
            vec![("Location".to_string(), "/rename-other.txt".to_string())],
        );
    }
    if local_path == "/rename-multistatus.txt" {
        return Http1Response::empty(207, Vec::new());
    }
    if destination.is_empty() {
        return text_error(400, "Destination required.");
    }

    let (dest, _) = parse_destination_path_and_netloc(destination);
    let overwrite = !req
        .header("overwrite")
        .unwrap_or("T")
        .eq_ignore_ascii_case("F");
    let if_hdr = req.header("if").unwrap_or("");
    let expected = req.header("if-match").unwrap_or("").trim();

    let mut store = shared.store.lock().unwrap();
    record_if_header(&mut store, "MOVE", local_path, if_hdr);
    if is_locked_out(&store, local_path, if_hdr) {
        return locked_resp();
    }
    if check_precondition_failed(&store, local_path, if_hdr) {
        return precondition_failed_resp();
    }
    if !expected.is_empty() && store.etag_of(local_path).as_deref() != Some(expected) {
        return precondition_failed_resp();
    }

    let tagged = if_hdr.trim();
    if tagged.starts_with('<') && local_path.contains("/.sshboss-lock-") {
        if dest == "/lock-overwrite-race.bin" && shared.cfg.lock_staging {
            store.add_file(&dest, b"changed before MOVE".to_vec());
        }
        let tagged_re = Regex::new(r"<([^>]*)>\s*\(([^)]*)\)").unwrap();
        let groups: Vec<(String, String)> = tagged_re
            .captures_iter(tagged)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        if groups.len() != 2 {
            return precondition_failed_resp();
        }
        let (src_path, _) = parse_destination_path_and_netloc(&groups[0].0);
        let (dst_path, _) = parse_destination_path_and_netloc(&groups[1].0);
        let tok_re = Regex::new(r"^\s*<([^>]*)>\s*$").unwrap();
        let tag_re = Regex::new(r"^\s*\[(.*?)\]\s*$").unwrap();
        let src_tok = tok_re.captures(&groups[0].1).map(|c| c[1].to_string());
        let dst_tag = tag_re.captures(&groups[1].1).map(|c| c[1].to_string());
        let held_tok = store.lock_owner(local_path).map(|l| l.token.clone());
        let current_dst_etag = store.etag_of(&dest);
        if src_path != local_path
            || dst_path != dest
            || held_tok.is_none()
            || src_tok != held_tok
            || dst_tag.is_none()
            || dst_tag != current_dst_etag
        {
            return precondition_failed_resp();
        }
    }

    match store.move_item(local_path, &dest, overwrite) {
        "created" => Http1Response::empty(201, Vec::new()),
        "replaced" => Http1Response::empty(204, Vec::new()),
        "missing-source" => text_error(404, "Not Found."),
        "precondition" => text_error(412, "The destination exists."),
        "no-parent" => text_error(409, "The destination's parent is missing."),
        _ => text_error(403, "Forbidden."),
    }
}

fn handle_copy(req: &Http1Request, local_path: &str, shared: &DavShared) -> Http1Response {
    let mut store = shared.store.lock().unwrap();
    if store.reject_next_copy || shared.cfg.no_copy {
        store.reject_next_copy = false;
        return text_error(405, "COPY is disabled for this request.");
    }
    let destination = req.header("destination").unwrap_or("");
    if destination.is_empty() {
        return text_error(400, "Destination required.");
    }
    let (dest, netloc) = parse_destination_path_and_netloc(destination);
    if let Some(netloc) = netloc {
        let host = req.header("host").unwrap_or("");
        if !netloc.eq_ignore_ascii_case(host) {
            return text_error(502, "Destination must be on this server.");
        }
    }
    let overwrite = !req
        .header("overwrite")
        .unwrap_or("T")
        .eq_ignore_ascii_case("F");
    let if_hdr = req.header("if").unwrap_or("");
    record_if_header(&mut store, "COPY", local_path, if_hdr);
    if check_precondition_failed(&store, local_path, if_hdr) {
        return precondition_failed_resp();
    }
    match store.copy(local_path, &dest, overwrite) {
        "created" => Http1Response::empty(201, Vec::new()),
        "replaced" => Http1Response::empty(204, Vec::new()),
        "missing-source" => text_error(404, "Not Found."),
        "precondition" => text_error(412, "The destination exists."),
        "no-parent" => text_error(409, "The destination's parent is missing."),
        _ => text_error(403, "Forbidden."),
    }
}

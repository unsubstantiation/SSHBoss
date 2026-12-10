//! Pure-Rust Chrome DevTools Protocol (CDP) loopback HTTP and RFC 6455 WebSocket
//! client for driving Android WebView smoke and SAF verification suites without
//! external runtime dependencies.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_EVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Target entry returned by `GET http://127.0.0.1:9222/json`.
#[derive(Debug, Clone, Deserialize)]
pub struct CdpTarget {
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Structured HTTP-like refusal or transport error returned by `SSHBossTransport.request`.
#[derive(Debug, Clone)]
pub struct InvokeError {
    pub status: Option<u16>,
    pub message: String,
    pub payload: Value,
}

impl std::fmt::Display for InvokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(code) => write!(f, "{} (status {code})", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

/// Outcome of a probed `SSHBossTransport.request` call (`attempt`).
#[derive(Debug, Clone)]
pub enum AttemptOutcome {
    Ok(Value),
    Refused(InvokeError),
}

impl AttemptOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }

    pub fn to_debug_json(&self) -> Value {
        match self {
            Self::Ok(reply) => json!({ "ok": true, "reply": reply }),
            Self::Refused(err) => json!({
                "ok": false,
                "status": err.status,
                "message": err.message,
                "payload": err.payload,
            }),
        }
    }
}

/// Pure-Rust RFC 3174 SHA-1 digest used solely for RFC 6455 `Sec-WebSocket-Accept`.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` for a base64 client key.
pub fn websocket_accept_key(client_key_b64: &str) -> String {
    let mut input = Vec::with_capacity(client_key_b64.len() + WS_GUID.len());
    input.extend_from_slice(client_key_b64.as_bytes());
    input.extend_from_slice(WS_GUID);
    BASE64.encode(sha1_digest(&input))
}

/// Percent-encode a URI component matching ECMAScript `encodeURIComponent`.
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decode a URI component matching ECMAScript `decodeURIComponent`.
pub fn decode_uri_component(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("truncated percent escape in {s:?}"));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| format!("invalid percent escape in {s:?}"))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid hex escape %{hex} in {s:?}"))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("decoded URI is not valid UTF-8: {e}"))
}

fn resolve_loopback_or_host(host: &str, port: u16) -> Result<SocketAddr, String> {
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {host}:{port}"))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_end = raw
            .get(pos..)
            .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
            .ok_or_else(|| "malformed chunked response: missing chunk size CRLF".to_string())?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "malformed chunk size header".to_string())?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size {size_hex:?}"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err("truncated chunked response body".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

/// Query `GET http://127.0.0.1:<port>/json` on an `adb forward` DevTools endpoint.
pub fn fetch_cdp_targets(port: u16, timeout: Duration) -> Result<Vec<CdpTarget>, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let req = format!(
        "GET /json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write /json request: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut header_end = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut scratch = [0u8; 4096];

    loop {
        let n = match stream.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read /json response: {e}")),
        };
        raw.extend_from_slice(&scratch[..n]);

        if header_end.is_none() {
            if let Some(end) = find_header_end(&raw) {
                header_end = Some(end);
                let head_str = String::from_utf8_lossy(&raw[..end]);
                let mut lines = head_str.split("\r\n");
                let status_line = lines.next().unwrap_or("");
                if !status_line.contains(" 200") {
                    return Err(format!("unexpected /json HTTP status: {status_line}"));
                }
                for line in lines {
                    if let Some((name, val)) = line.split_once(':') {
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            content_length = val.trim().parse::<usize>().ok();
                        } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                            && val.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        }
                    }
                }
            }
        }

        if let (Some(end), Some(expected_len)) = (header_end, content_length) {
            if raw.len() >= end + expected_len {
                break;
            }
        }
        if let Some(end) = header_end {
            if is_chunked && raw[end..].windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
        }
    }

    let end = header_end.ok_or_else(|| "incomplete HTTP headers from /json".to_string())?;
    let body = if let Some(expected_len) = content_length {
        if raw.len() < end + expected_len {
            return Err("truncated /json Content-Length body".to_string());
        }
        raw[end..end + expected_len].to_vec()
    } else if is_chunked {
        decode_chunked_body(&raw[end..])?
    } else {
        raw[end..].to_vec()
    };

    serde_json::from_slice(&body).map_err(|e| format!("parse /json targets: {e}"))
}

/// Active Chrome DevTools Protocol WebSocket session against an Android WebView page.
pub struct CdpSession {
    stream: TcpStream,
    read_buf: Vec<u8>,
    read_pos: usize,
    next_id: u64,
    mask_seed: u64,
    default_timeout: Duration,
}

impl CdpSession {
    /// Poll `http://127.0.0.1:<port>/json` for a `tauri.localhost` page target and
    /// open a CDP WebSocket session to it.
    pub fn connect_tauri_page(port: u16, poll_attempts: usize) -> Result<Self, String> {
        let mut ws_url: Option<String> = None;
        let mut last_err = String::new();
        for attempt in 0..poll_attempts {
            match fetch_cdp_targets(port, CONNECT_TIMEOUT) {
                Ok(targets) => {
                    if let Some(found) = targets.into_iter().find(|item| {
                        item.target_type == "page"
                            && item.web_socket_debugger_url.is_some()
                            && item.url.contains("tauri.localhost")
                    }) {
                        ws_url = found.web_socket_debugger_url;
                        break;
                    }
                    last_err = "no tauri.localhost page target advertised yet".to_string();
                }
                Err(e) => {
                    last_err = e;
                }
            }
            if attempt + 1 < poll_attempts {
                thread::sleep(Duration::from_secs(1));
            }
        }
        let target_ws = ws_url.ok_or_else(|| {
            format!("No Tauri Android WebView DevTools target became available ({last_err})")
        })?;
        Self::connect_ws(&target_ws)
    }

    /// Perform an RFC 6455 client handshake against a `ws://` URL.
    pub fn connect_ws(ws_url: &str) -> Result<Self, String> {
        let parsed = Url::parse(ws_url).map_err(|e| format!("parse ws url {ws_url:?}: {e}"))?;
        if parsed.scheme() != "ws" {
            return Err(format!("unsupported WebSocket scheme in {ws_url:?}"));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("missing host in {ws_url:?}"))?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| format!("missing port in {ws_url:?}"))?;
        let addr = resolve_loopback_or_host(host, port)?;

        let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|e| format!("connect WebSocket {addr}: {e}"))?;
        stream
            .set_nodelay(true)
            .map_err(|e| format!("set_nodelay: {e}"))?;
        stream
            .set_read_timeout(Some(CONNECT_TIMEOUT))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        stream
            .set_write_timeout(Some(DEFAULT_EVAL_TIMEOUT))
            .map_err(|e| format!("set_write_timeout: {e}"))?;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let mut nonce = [0u8; 16];
        let mut state = nanos ^ 0x9E37_79B9_7F4A_7C15;
        for byte in &mut nonce {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state & 0xFF) as u8;
        }
        let client_key = BASE64.encode(nonce);
        let expected_accept = websocket_accept_key(&client_key);

        let mut resource = parsed.path().to_string();
        if resource.is_empty() {
            resource.push('/');
        }
        if let Some(q) = parsed.query() {
            resource.push('?');
            resource.push_str(q);
        }

        let handshake = format!(
            "GET {resource} HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {client_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .map_err(|e| format!("write WebSocket handshake: {e}"))?;

        let mut raw = Vec::with_capacity(1024);
        let mut scratch = [0u8; 1024];
        let header_end = loop {
            let n = match stream.read(&mut scratch) {
                Ok(0) => {
                    return Err("WebSocket upgrade closed before headers completed".to_string())
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read WebSocket handshake: {e}")),
            };
            raw.extend_from_slice(&scratch[..n]);
            if let Some(end) = find_header_end(&raw) {
                break end;
            }
            if raw.len() > 32 * 1024 {
                return Err("WebSocket upgrade headers exceeded 32 KiB".to_string());
            }
        };

        let head = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        if !status.starts_with("HTTP/1.1 101") {
            return Err(format!("WebSocket upgrade rejected: {status}"));
        }
        let mut accept_ok = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                    && val.trim() == expected_accept
                {
                    accept_ok = true;
                }
            }
        }
        if !accept_ok {
            return Err("WebSocket upgrade missing or invalid Sec-WebSocket-Accept".to_string());
        }

        let leftover = raw[header_end..].to_vec();
        Ok(Self {
            stream,
            read_buf: leftover,
            read_pos: 0,
            next_id: 0,
            mask_seed: state ^ 0xA5A5_5A5A_C3C3_3C3C,
            default_timeout: DEFAULT_EVAL_TIMEOUT,
        })
    }

    pub fn set_default_timeout(&mut self, timeout: Duration) {
        self.default_timeout = timeout;
    }

    /// Wait until Tauri's initial document settles (`readyState === 'complete'` and
    /// `SSHBossTransport.mode === 'tauri'`) across two consecutive probes.
    pub fn wait_for_tauri_ready(&mut self) -> Result<(), String> {
        let mut stable = 0usize;
        for _ in 0..60 {
            let probe = self.evaluate_with_timeout(
                "document.readyState === 'complete' && window.SSHBossTransport?.mode === 'tauri'",
                Duration::from_secs(10),
            )?;
            if probe == Value::Bool(true) {
                stable += 1;
                if stable >= 2 {
                    return Ok(());
                }
            } else {
                stable = 0;
            }
            thread::sleep(Duration::from_secs(1));
        }
        Err("WebView did not become ready".to_string())
    }

    /// Evaluate a JavaScript expression via CDP `Runtime.evaluate` (`awaitPromise: true`,
    /// `returnByValue: true`) using the session's default timeout.
    pub fn evaluate(&mut self, expression: &str) -> Result<Value, String> {
        let timeout = self.default_timeout;
        self.evaluate_with_timeout(expression, timeout)
    }

    /// Evaluate a JavaScript expression via CDP `Runtime.evaluate` with an explicit timeout.
    pub fn evaluate_with_timeout(
        &mut self,
        expression: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        let payload = serde_json::to_vec(&json!({
            "id": id,
            "method": "Runtime.evaluate",
            "params": {
                "expression": expression,
                "awaitPromise": true,
                "returnByValue": true,
            }
        }))
        .map_err(|e| format!("serialize CDP request: {e}"))?;

        self.write_frame(0x1, &payload)?;
        let deadline = Instant::now() + timeout;

        loop {
            let text = self.read_message(deadline)?;
            let msg: Value =
                serde_json::from_str(&text).map_err(|e| format!("parse CDP message: {e}"))?;
            if msg.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(format!("CDP protocol error: {err}"));
            }
            let result = msg.get("result").cloned().unwrap_or(Value::Null);
            if let Some(exc) = result.get("exceptionDetails") {
                let desc = exc
                    .get("exception")
                    .and_then(|e| e.get("description").or_else(|| e.get("value")))
                    .and_then(Value::as_str)
                    .or_else(|| exc.get("text").and_then(Value::as_str))
                    .map(str::to_string)
                    .unwrap_or_else(|| exc.to_string());
                return Err(desc);
            }
            let val = result
                .get("result")
                .and_then(|r| r.get("value"))
                .cloned()
                .unwrap_or(Value::Null);
            return Ok(val);
        }
    }

    /// Execute `window.SSHBossTransport.request(method, path, body)` and capture
    /// either the JSON reply or the structured `{ status, message, payload }` refusal.
    pub fn attempt(
        &mut self,
        method: &str,
        path: &str,
        body: Value,
    ) -> Result<AttemptOutcome, String> {
        self.attempt_with_timeout(method, path, body, self.default_timeout)
    }

    pub fn attempt_with_timeout(
        &mut self,
        method: &str,
        path: &str,
        body: Value,
        timeout: Duration,
    ) -> Result<AttemptOutcome, String> {
        let method_js = serde_json::to_string(method).map_err(|e| e.to_string())?;
        let path_js = serde_json::to_string(path).map_err(|e| e.to_string())?;
        let body_js = serde_json::to_string(&body).map_err(|e| e.to_string())?;
        let expr = format!(
            "(async () => {{\n\
               try {{\n\
                 const reply = await window.SSHBossTransport.request({method_js}, {path_js}, {body_js});\n\
                 return {{ ok: true, reply: reply ?? null }};\n\
               }} catch (e) {{\n\
                 return {{\n\
                   ok: false,\n\
                   status: typeof e?.status === 'number' ? e.status : null,\n\
                   message: String(e?.message ?? e),\n\
                   payload: e?.payload ?? null,\n\
                 }};\n\
               }}\n\
             }})()"
        );
        let outcome = self.evaluate_with_timeout(&expr, timeout)?;
        if outcome.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(AttemptOutcome::Ok(
                outcome.get("reply").cloned().unwrap_or(Value::Null),
            ))
        } else {
            let status = outcome
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok());
            let message = outcome
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("request failed")
                .to_string();
            let payload = outcome.get("payload").cloned().unwrap_or(Value::Null);
            Ok(AttemptOutcome::Refused(InvokeError {
                status,
                message,
                payload,
            }))
        }
    }

    /// Execute `window.SSHBossTransport.request(method, path, body)` and return
    /// `Err(InvokeError)` on refusal or transport failure.
    pub fn invoke(&mut self, method: &str, path: &str, body: Value) -> Result<Value, InvokeError> {
        match self.attempt(method, path, body) {
            Ok(AttemptOutcome::Ok(reply)) => Ok(reply),
            Ok(AttemptOutcome::Refused(err)) => Err(err),
            Err(transport_err) => Err(InvokeError {
                status: None,
                message: transport_err,
                payload: Value::Null,
            }),
        }
    }

    /// Invoke a raw `window.__TAURI_INTERNALS__.invoke(cmd, args)` command.
    pub fn native_invoke(&mut self, cmd: &str, args: Option<Value>) -> Result<Value, String> {
        let cmd_js = serde_json::to_string(cmd).map_err(|e| e.to_string())?;
        let call = match args {
            Some(v) => {
                let args_js = serde_json::to_string(&v).map_err(|e| e.to_string())?;
                format!("window.__TAURI_INTERNALS__.invoke({cmd_js}, {args_js})")
            }
            None => format!("window.__TAURI_INTERNALS__.invoke({cmd_js})"),
        };
        let expr = format!(
            "(async () => {{\n\
               try {{\n\
                 const value = await {call};\n\
                 return {{ ok: true, value: value ?? null }};\n\
               }} catch (e) {{\n\
                 return {{ ok: false, error: String(e?.message ?? e) }};\n\
               }}\n\
             }})()"
        );
        let out = self.evaluate(&expr)?;
        if out.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(out.get("value").cloned().unwrap_or(Value::Null))
        } else {
            Err(out
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("native invoke failed")
                .to_string())
        }
    }

    /// Send an RFC 6455 close frame (best effort).
    pub fn close(mut self) {
        let _ = self.write_frame(0x8, &[]);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    fn next_mask_key(&mut self) -> [u8; 4] {
        self.mask_seed ^= self.mask_seed << 13;
        self.mask_seed ^= self.mask_seed >> 7;
        self.mask_seed ^= self.mask_seed << 17;
        let bytes = (self.mask_seed as u32).to_le_bytes();
        if bytes == [0, 0, 0, 0] {
            [0x37, 0xFA, 0x21, 0x3D]
        } else {
            bytes
        }
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mask = self.next_mask_key();
        let len = payload.len();
        let mut frame = Vec::with_capacity(14 + len);
        frame.push(0x80 | (opcode & 0x0F));
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 0xFFFF {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("write WebSocket frame: {e}"))
    }

    fn read_exact_buffered(&mut self, dst: &mut [u8], deadline: Instant) -> Result<(), String> {
        let mut filled = 0usize;
        while filled < dst.len() {
            let buffered = self.read_buf.len().saturating_sub(self.read_pos);
            if buffered > 0 {
                let take = buffered.min(dst.len() - filled);
                dst[filled..filled + take]
                    .copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
                self.read_pos += take;
                filled += take;
                if self.read_pos >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                continue;
            }

            let now = Instant::now();
            if now >= deadline {
                return Err("DevTools evaluation timed out".to_string());
            }
            let remaining = (deadline - now).max(Duration::from_millis(25));
            self.stream
                .set_read_timeout(Some(remaining))
                .map_err(|e| format!("set_read_timeout: {e}"))?;

            let mut scratch = [0u8; 8192];
            match self.stream.read(&mut scratch) {
                Ok(0) => return Err("DevTools WebSocket closed by peer".to_string()),
                Ok(n) => {
                    self.read_buf.extend_from_slice(&scratch[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err("DevTools evaluation timed out".to_string());
                }
                Err(e) => return Err(format!("read WebSocket frame: {e}")),
            }
        }
        Ok(())
    }

    fn read_message(&mut self, deadline: Instant) -> Result<String, String> {
        let mut assembled = Vec::new();
        let mut collecting = false;

        loop {
            let mut head = [0u8; 2];
            self.read_exact_buffered(&mut head, deadline)?;
            let fin = (head[0] & 0x80) != 0;
            let opcode = head[0] & 0x0F;
            let masked = (head[1] & 0x80) != 0;
            let len_code = (head[1] & 0x7F) as usize;

            let payload_len = match len_code {
                0..=125 => len_code,
                126 => {
                    let mut ext = [0u8; 2];
                    self.read_exact_buffered(&mut ext, deadline)?;
                    u16::from_be_bytes(ext) as usize
                }
                _ => {
                    let mut ext = [0u8; 8];
                    self.read_exact_buffered(&mut ext, deadline)?;
                    usize::try_from(u64::from_be_bytes(ext))
                        .map_err(|_| "WebSocket frame exceeds addressable memory".to_string())?
                }
            };

            let mask_key = if masked {
                let mut key = [0u8; 4];
                self.read_exact_buffered(&mut key, deadline)?;
                Some(key)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.read_exact_buffered(&mut payload, deadline)?;
            }
            if let Some(mask) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }

            match opcode {
                0x8 => return Err("DevTools WebSocket closed by peer".to_string()),
                0x9 => {
                    self.write_frame(0xA, &payload)?;
                }
                0xA => {}
                0x1 | 0x2 => {
                    assembled.clear();
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|e| format!("DevTools text frame is not UTF-8: {e}"));
                    }
                    collecting = true;
                }
                0x0 if collecting => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|e| format!("DevTools continuation frame is not UTF-8: {e}"));
                    }
                }
                other => {
                    return Err(format!("unexpected WebSocket opcode 0x{other:x}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn rfc6455_websocket_accept_matches_spec_vector() {
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn uri_component_round_trips_saf_document_ids() {
        let raw = "primary:Documents/SSHBoss-Ungranted-Smoke/marker.txt";
        let encoded = encode_uri_component(raw);
        assert_eq!(
            encoded,
            "primary%3ADocuments%2FSSHBoss-Ungranted-Smoke%2Fmarker.txt"
        );
        assert_eq!(decode_uri_component(&encoded).unwrap(), raw);
    }

    fn read_server_masked_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        stream.read_exact(&mut h).unwrap();
        let opcode = h[0] & 0x0F;
        assert_ne!(h[1] & 0x80, 0, "client frames must be masked per RFC 6455");
        let len_code = (h[1] & 0x7F) as usize;
        let len = match len_code {
            0..=125 => len_code,
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).unwrap();
                u16::from_be_bytes(ext) as usize
            }
            _ => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).unwrap();
                u64::from_be_bytes(ext) as usize
            }
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).unwrap();
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        (opcode, data)
    }

    fn write_server_frame(stream: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8]) {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | opcode);
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else if payload.len() <= 0xFFFF {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        stream.write_all(&out).unwrap();
    }

    #[test]
    fn cdp_session_discovers_target_handles_ping_and_large_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            // 1. Handle GET /json target discovery
            let (mut http_conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = http_conn.read(&mut req_buf).unwrap();
            let body = format!(
                r#"[{{"type":"page","url":"http://tauri.localhost/index.html","webSocketDebuggerUrl":"ws://localhost:{port}/devtools/page/1"}}]"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            http_conn.write_all(resp.as_bytes()).unwrap();
            drop(http_conn);

            // 2. Handle WebSocket upgrade + CDP messages
            let (mut ws_conn, _) = listener.accept().unwrap();
            let mut hs = Vec::new();
            let mut byte = [0u8; 1];
            while !hs.ends_with(b"\r\n\r\n") {
                ws_conn.read_exact(&mut byte).unwrap();
                hs.push(byte[0]);
            }
            let hs_str = String::from_utf8_lossy(&hs);
            let key = hs_str
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept = websocket_accept_key(key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            ws_conn.write_all(upgrade.as_bytes()).unwrap();

            let (op, frame) = read_server_masked_frame(&mut ws_conn);
            assert_eq!(op, 0x1);
            let msg: Value = serde_json::from_slice(&frame).unwrap();
            let id = msg["id"].as_u64().unwrap();
            assert!(msg["params"]["expression"]
                .as_str()
                .unwrap()
                .len()
                > 70_000);

            // Send unsolicited event + Ping before fragmented response
            write_server_frame(
                &mut ws_conn,
                true,
                0x1,
                br#"{"method":"Runtime.consoleAPICalled","params":{}}"#,
            );
            write_server_frame(&mut ws_conn, true, 0x9, b"hb");
            let (pong_op, pong_payload) = read_server_masked_frame(&mut ws_conn);
            assert_eq!(pong_op, 0xA);
            assert_eq!(pong_payload, b"hb");

            let reply = serde_json::to_vec(&json!({
                "id": id,
                "result": { "result": { "type": "object", "value": { "ok": true, "size": 70000 } } }
            }))
            .unwrap();
            let mid = reply.len() / 2;
            write_server_frame(&mut ws_conn, false, 0x1, &reply[..mid]);
            write_server_frame(&mut ws_conn, true, 0x0, &reply[mid..]);
        });

        let mut cdp = CdpSession::connect_tauri_page(port, 3).unwrap();
        let big_expr = format!("'{}'", "x".repeat(70_010));
        let val = cdp.evaluate(&big_expr).unwrap();
        assert_eq!(val["ok"], Value::Bool(true));
        assert_eq!(val["size"], json!(70000));
        cdp.close();
        server.join().unwrap();
    }
}

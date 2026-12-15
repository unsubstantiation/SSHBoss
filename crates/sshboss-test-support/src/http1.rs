//! Minimal async HTTP/1.1 wire parser and response writer shared by the
//! loopback WebDAV (`dav_server`) and S3 (`s3_server`) test fixtures.
//!
//! Deliberately supports non-standard WebDAV verbs (`PROPFIND`, `PROPPATCH`,
//! `MKCOL`, `MOVE`, `COPY`, `LOCK`, `UNLOCK`), preserves exact raw request
//! targets for AWS Signature Version 4 verification, and models mid-response
//! connection drops (`DropBeforeStatus`, `TruncateBodyAt`) that standard HTTP
//! frameworks prevent.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone)]
pub struct Http1Request {
    pub method: String,
    pub raw_target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Http1Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn raw_path_and_query(&self) -> (&str, &str) {
        let target = if let Some(after_scheme) = self
            .raw_target
            .strip_prefix("http://")
            .or_else(|| self.raw_target.strip_prefix("https://"))
        {
            match after_scheme.find('/') {
                Some(idx) => &after_scheme[idx..],
                None => "/",
            }
        } else {
            self.raw_target.as_str()
        };
        let without_frag = target.split('#').next().unwrap_or(target);
        match without_frag.split_once('?') {
            Some((p, q)) => (if p.is_empty() { "/" } else { p }, q),
            None => (if without_frag.is_empty() { "/" } else { without_frag }, ""),
        }
    }

    pub fn wants_close(&self) -> bool {
        self.header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
    }
}

pub enum Http1Response {
    Normal {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        chunk_delay: Option<Duration>,
    },
    /// Drops the underlying connection before writing any status byte.
    DropBeforeStatus,
    /// Writes headers (advertising full `Content-Length`), writes at most
    /// `cut_bytes` of `body`, flushes, and immediately drops the connection.
    TruncateBodyAt {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        cut_bytes: usize,
    },
    /// WebDAV staging LOCK fault modes (`slow-headers`, `slow-body`, `slow-no-header`).
    DelayedLock {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        delay_before_headers: Option<Duration>,
        delay_before_body: Option<Duration>,
    },
}

impl Http1Response {
    pub fn simple(
        status: u16,
        content_type: &str,
        body: impl Into<Vec<u8>>,
        extra_headers: Vec<(String, String)>,
    ) -> Self {
        let mut headers = Vec::with_capacity(extra_headers.len() + 1);
        if !content_type.is_empty() {
            headers.push(("Content-Type".to_string(), content_type.to_string()));
        }
        headers.extend(extra_headers);
        Self::Normal {
            status,
            headers,
            body: body.into(),
            chunk_delay: None,
        }
    }

    pub fn empty(status: u16, extra_headers: Vec<(String, String)>) -> Self {
        Self::Normal {
            status,
            headers: extra_headers,
            body: Vec::new(),
            chunk_delay: None,
        }
    }
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        409 => "Conflict",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        423 => "Locked",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Reads a single HTTP/1.1 request from `stream`, leaving any pipelined bytes
/// for the next request in `buf`. Returns `Ok(None)` on clean EOF before a
/// request starts.
pub async fn read_http1_request<S>(stream: &mut S, buf: &mut Vec<u8>) -> io::Result<Option<Http1Request>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let header_end = loop {
        if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 256 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP header too large"));
        }
        let mut tmp = [0u8; 8192];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside HTTP request headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = buf[..header_end].to_vec();
    buf.drain(..header_end + 4);

    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Empty request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP method"))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP target"))?
        .to_string();

    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_string(), val.trim().to_string()));
        }
    }

    if headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue"))
    {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        stream.flush().await?;
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let body = if is_chunked {
        read_chunked_body(stream, buf).await?
    } else if let Some(len) = content_length {
        read_exact_from_buf(stream, buf, len).await?
    } else {
        Vec::new()
    };

    Ok(Some(Http1Request {
        method,
        raw_target,
        headers,
        body,
    }))
}

async fn read_exact_from_buf<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    len: usize,
) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    while buf.len() < len {
        let mut tmp = [0u8; 32768];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before Content-Length satisfied",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let out = buf[..len].to_vec();
    buf.drain(..len);
    Ok(out)
}

async fn read_line_crlf<S>(stream: &mut S, buf: &mut Vec<u8>) -> io::Result<String>
where
    S: AsyncRead + Unpin,
{
    let pos = loop {
        if let Some(idx) = find_subslice(buf, b"\r\n") {
            break idx;
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside chunked framing",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
    buf.drain(..pos + 2);
    Ok(line)
}

async fn read_chunked_body<S>(stream: &mut S, buf: &mut Vec<u8>) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    loop {
        let size_line = read_line_crlf(stream, buf).await?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain trailing headers until empty line.
            loop {
                let trailer = read_line_crlf(stream, buf).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        let chunk = read_exact_from_buf(stream, buf, chunk_len).await?;
        out.extend_from_slice(&chunk);
        let crlf = read_exact_from_buf(stream, buf, 2).await?;
        if crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Missing CRLF after chunk",
            ));
        }
    }
}

/// Writes an `Http1Response` to `stream`. Returns `Ok(true)` if the connection
/// must be closed immediately (abrupt drop or `Connection: close`), or
/// `Ok(false)` if keep-alive can continue.
pub async fn write_http1_response<S>(
    stream: &mut S,
    is_head: bool,
    resp: Http1Response,
) -> io::Result<bool>
where
    S: AsyncWrite + Unpin,
{
    match resp {
        Http1Response::DropBeforeStatus => Ok(true),
        Http1Response::TruncateBodyAt {
            status,
            headers,
            body,
            cut_bytes,
        } => {
            let head = format_response_head(status, &headers, Some(body.len()));
            stream.write_all(head.as_bytes()).await?;
            if !is_head && !body.is_empty() {
                let end = cut_bytes.min(body.len());
                stream.write_all(&body[..end]).await?;
            }
            stream.flush().await?;
            Ok(true)
        }
        Http1Response::DelayedLock {
            status,
            headers,
            body,
            delay_before_headers,
            delay_before_body,
        } => {
            if let Some(d) = delay_before_headers {
                tokio::time::sleep(d).await;
            }
            let head = format_response_head(status, &headers, Some(body.len()));
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            if let Some(d) = delay_before_body {
                tokio::time::sleep(d).await;
            }
            if !is_head && !body.is_empty() {
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            }
            Ok(false)
        }
        Http1Response::Normal {
            status,
            headers,
            body,
            chunk_delay,
        } => {
            let has_cl = headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
            let default_cl = if has_cl || matches!(status, 204 | 304) {
                None
            } else {
                Some(body.len())
            };
            let head = format_response_head(status, &headers, default_cl);
            stream.write_all(head.as_bytes()).await?;
            if !is_head && !body.is_empty() && !matches!(status, 204 | 304) {
                if let Some(delay) = chunk_delay {
                    for chunk in body.chunks(32768) {
                        stream.write_all(chunk).await?;
                        stream.flush().await?;
                        tokio::time::sleep(delay).await;
                    }
                } else {
                    stream.write_all(&body).await?;
                }
            }
            stream.flush().await?;
            let close = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close"));
            Ok(close)
        }
    }
}

fn format_response_head(
    status: u16,
    headers: &[(String, String)],
    content_length: Option<usize>,
) -> String {
    let mut out = format!("HTTP/1.1 {} {}\r\n", status, reason_phrase(status));
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    if let Some(cl) = content_length {
        out.push_str(&format!("Content-Length: {cl}\r\n"));
    }
    out.push_str("\r\n");
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn now_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Days since 1970-01-01 to `(year, month, day)`, from the platform calendar helper.
pub use sshboss_platform::terminal::civil_from_days;

pub fn format_http_date(epoch_secs: i64) -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = epoch_secs.div_euclid(86_400);
    let rem = epoch_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let wday = (days + 4).rem_euclid(7) as usize;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAYS[wday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

pub fn format_iso8601_millis(epoch_secs: f64) -> String {
    let whole = epoch_secs.floor() as i64;
    let days = whole.div_euclid(86_400);
    let rem = whole.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.000Z")
}

/// Normalizes slash-separated fixture paths without ever consulting the host
/// filesystem. Both FTP and SFTP share this so `..` and repeated separators
/// cannot acquire protocol-specific meaning.
pub fn normalize_virtual_path(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            value => stack.push(value),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Maps an already-normalized virtual path onto a fixture root. Only normal
/// host path components are appended; separators and `..` stay virtual.
pub fn map_virtual_to_fs(root: &Path, virtual_path: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for component in Path::new(virtual_path.trim_start_matches('/')).components() {
        if let std::path::Component::Normal(segment) = component {
            out.push(segment);
        }
    }
    out
}

pub fn write_ca_cert_pem(dir: &Path, file_name: &str, pem: &[u8]) -> PathBuf {
    let path = dir.join(file_name);
    std::fs::write(&path, pem).expect("write test CA PEM");
    path
}

pub fn format_ftp_compact_utc(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let rem = epoch_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}{hour:02}{min:02}{sec:02}")
}

pub use sshboss_proto::xml::escape_text as xml_escape;

pub fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Form/query percent-decoder that leaves `+` literal (matching `urllib.parse.unquote`,
/// NOT `unquote_plus`, unless `plus_as_space` is true — wait: Python's `parse_qs` uses
/// `unquote_plus`! Let's expose both `percent_decode` for `unquote` and `query_decode`
/// for `parse_qs`).
pub fn query_decode(raw: &str) -> String {
    let replaced = raw.replace('+', " ");
    percent_decode(&replaced)
}

pub fn parse_query_map(raw_query: &str) -> std::collections::HashMap<String, Vec<String>> {
    let mut out: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    if raw_query.is_empty() {
        return out;
    }
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (query_decode(k), query_decode(v)),
            None => (query_decode(part), String::new()),
        };
        out.entry(k).or_default().push(v);
    }
    out
}

pub fn uri_encode(value: &str, keep_slash: bool) -> String {
    sshboss_crypto::encoding::rfc3986_encode(value, keep_slash)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_and_iso_dates_match_utc_reference_stamps() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
        assert_eq!(
            format_iso8601_millis(1_700_000_000.0),
            "2023-11-14T22:13:20.000Z"
        );
    }
}

//! Browser-viewer support for NX (nxagent) X2Go sessions.
//!
//! The classic NX path (`nx_backends`) draws into this host's own X server
//! through a local `nxproxy`. The browser viewer instead renders into a
//! private per-session Xvfb display that only this process can reach:
//! `nxproxy` draws there, frames are captured with `xwd`, synthetic input
//! is injected with `xdotool`, and the text clipboard is bridged with
//! `xclip`. Like `nxproxy` itself these are external X11 tools SSHBoss
//! launches rather than implements; the viewer exists only when every
//! tool is found (in practice, Linux desktops), and NX sessions fall back
//! to the native-window path otherwise. The private display listens on
//! its Unix socket only (`-nolisten tcp`) and requires a per-session
//! MIT-MAGIC-COOKIE whose file stays owner-only inside the session
//! directory.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use super::nx_backends::find_on_path;

#[cfg(unix)]
const MAX_TAIL_LINES: usize = 40;
#[cfg(unix)]
const MAX_LINE_CHARS: usize = 400;
#[cfg(unix)]
const PREFIX_XWD_BYTES: usize = 96 * 1024 * 1024;

/// Environment overrides for the viewer tools (same pattern as nxproxy).
const ENV_XVFB: &str = "SSHBOSS_NX_XVFB";
const ENV_XWD: &str = "SSHBOSS_NX_XWD";
const ENV_XDOTOOL: &str = "SSHBOSS_NX_XDOTOOL";
const ENV_XCLIP: &str = "SSHBOSS_NX_XCLIP";

fn env_tool(env: &str, program: &str) -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(env).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        // A set-but-missing override stays visible instead of silently
        // falling back to a different binary (same rule as nxproxy).
        return path.is_file().then_some(path);
    }
    find_on_path(program)
}

/// The external tools the NX browser viewer needs, resolved once per use.
#[derive(Clone, Debug)]
pub struct NxViewerTools {
    pub xvfb: PathBuf,
    pub xwd: PathBuf,
    pub xdotool: PathBuf,
    pub xclip: PathBuf,
}

/// Resolves every viewer tool; `None` when any is missing.
pub fn viewer_tools() -> Option<NxViewerTools> {
    Some(NxViewerTools {
        xvfb: env_tool(ENV_XVFB, "Xvfb")?,
        xwd: env_tool(ENV_XWD, "xwd")?,
        xdotool: env_tool(ENV_XDOTOOL, concat!("xdo", "tool"))?,
        xclip: env_tool(ENV_XCLIP, concat!("xc", "lip"))?,
    })
}

/// Whether the NX browser viewer can run on this host.
pub fn viewer_available() -> bool {
    viewer_tools().is_some()
}

/// Writes a one-entry Xauthority file (MIT-MAGIC-COOKIE-1, family Wild)
/// with a fresh random cookie for the private display. Callers keep the
/// file in the owner-only NX session directory and pass it to Xvfb as
/// `-auth` and to every X client as `XAUTHORITY`.
pub fn create_xauth_file(path: &Path) -> std::io::Result<()> {
    let mut cookie = [0u8; 16];
    for chunk in cookie.chunks_mut(8) {
        let random = rand::random::<u64>().to_le_bytes();
        chunk.copy_from_slice(&random[..chunk.len()]);
    }
    fn field(bytes: &mut Vec<u8>, data: &[u8]) {
        bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(data);
    }
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&u16::MAX.to_be_bytes()); // FamilyWild
    field(&mut bytes, b""); // address (wild)
    field(&mut bytes, b""); // display number (wild)
    field(&mut bytes, b"MIT-MAGIC-COOKIE-1");
    field(&mut bytes, &cookie);
    std::fs::write(path, &bytes)
}

#[cfg(unix)]
fn truncate_line(line: &str) -> String {
    if line.chars().count() > MAX_LINE_CHARS {
        let mut text: String = line.chars().take(MAX_LINE_CHARS).collect();
        text.push('…');
        text
    } else {
        line.to_string()
    }
}

/// A supervised private `Xvfb` display for one NX viewer session. The
/// display number is probed at spawn (a frame capture must succeed before
/// `nxproxy` is pointed at it). Dropping the session kills the server.
pub struct XvfbSession {
    child: Child,
    display: u32,
    readers: Vec<JoinHandle<()>>,
}

impl XvfbSession {
    pub fn display_string(&self) -> String {
        format!(":{}", self.display)
    }

    /// Starts Xvfb on the first free display in 90..110 whose frame
    /// capture answers, at the session geometry in depth 24. Unix-only in
    /// practice: other platforms return an error (the native-window NX
    /// path covers them).
    #[allow(unused_variables)]
    pub async fn spawn(
        xvfb: &Path,
        xwd: &Path,
        width: u32,
        height: u32,
        auth: &Path,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self, String> {
        #[cfg(not(unix))]
        {
            Err("the NX browser viewer needs a Unix Xvfb".to_string())
        }
        #[cfg(unix)]
        {
            let mut last_tail = String::new();
            for display in 90..110u32 {
                let socket = Path::new("/tmp/.X11-unix").join(format!("X{display}"));
                if socket.exists() {
                    continue;
                }
                let mut command = Command::new(xvfb);
                command
                    .args([
                        &format!(":{display}"),
                        "-screen",
                        "0",
                        &format!("{width}x{height}x24"),
                        "-auth",
                    ])
                    .arg(auth)
                    .args(["-nolisten", "tcp", "-noreset"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true);
                let mut child = match command.spawn() {
                    Ok(child) => child,
                    Err(error) => return Err(format!("could not start Xvfb: {error}")),
                };
                let tail = Arc::new(Mutex::new(VecDeque::new()));
                let mut readers = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    readers.push(spawn_reader(stdout, false, Arc::clone(&log), Arc::clone(&tail)));
                }
                if let Some(stderr) = child.stderr.take() {
                    readers.push(spawn_reader(stderr, true, Arc::clone(&log), Arc::clone(&tail)));
                }
                let display_string = format!(":{display}");
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let mut ready = false;
                while tokio::time::Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    if capture_frame(xwd, &display_string, auth, PREFIX_XWD_BYTES).await.is_ok() {
                        ready = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if ready {
                    return Ok(Self { child, display, readers });
                }
                last_tail = tail.lock().map(|lines| lines.iter().cloned().collect::<Vec<_>>().join("\n")).unwrap_or_default();
                let _ = child.start_kill();
                for reader in &readers {
                    reader.abort();
                }
            }
            if last_tail.is_empty() {
                Err("Xvfb did not become ready on any candidate display.".to_string())
            } else {
                Err(format!("Xvfb did not become ready:\n{last_tail}"))
            }
        }
    }
}

impl Drop for XvfbSession {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        for reader in &self.readers {
            reader.abort();
        }
    }
}

#[cfg(unix)]
fn spawn_reader<R>(
    stream: R,
    is_stderr: bool,
    log: Arc<dyn Fn(String) + Send + Sync>,
    tail: Arc<Mutex<VecDeque<String>>>,
) -> JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let text = truncate_line(line.trim_end());
            if is_stderr {
                if let Ok(mut tail) = tail.lock() {
                    if tail.len() >= MAX_TAIL_LINES {
                        tail.pop_front();
                    }
                    tail.push_back(text.clone());
                }
            }
            if !text.is_empty() {
                log(text);
            }
        }
    })
}

/// One captured frame, tightly packed RGBA.
#[derive(Debug, Clone)]
pub struct NxFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Captures the root window of `display` with one bounded `xwd` run and
/// converts it to RGBA. `max_bytes` caps the transfer (frame-sized).
pub async fn capture_frame(xwd: &Path, display: &str, auth: &Path, max_bytes: usize) -> Result<NxFrame, String> {
    let mut command = Command::new(xwd);
    command
        .args(["-root", "-silent", "-display", display])
        .env("XAUTHORITY", auth)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| format!("could not start xwd: {error}"))?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let bytes = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stdout.read(&mut chunk).await {
                Ok(0) => break,
                Ok(count) => {
                    buf.extend_from_slice(&chunk[..count]);
                    if buf.len() > max_bytes {
                        return Err("xwd output exceeds the frame bound".to_string());
                    }
                }
                Err(error) => return Err(format!("xwd read failed: {error}")),
            }
        }
        Ok(buf)
    })
    .await;
    match bytes {
        Ok(Ok(bytes)) => parse_xwd(&bytes),
        Ok(Err(error)) => Err(error),
        Err(_) => Err("xwd capture timed out".to_string()),
    }
}

/// Parses an `xwd` ZPixmap dump (32 bits per pixel, TrueColor masks) into
/// tightly packed RGBA with opaque alpha. Both file byte orders are
/// handled (the 100-byte header states its own). Anything else is refused
/// rather than guessed.
pub fn parse_xwd(bytes: &[u8]) -> Result<NxFrame, String> {
    if bytes.len() < 100 {
        return Err("xwd output is truncated".to_string());
    }
    let be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    let big_endian = if be == 100 {
        true
    } else if u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == 100 {
        false
    } else {
        return Err("xwd header size is not recognized".to_string());
    };
    let word = |index: usize| -> u32 {
        let field = &bytes[index * 4..index * 4 + 4];
        if big_endian {
            u32::from_be_bytes(field.try_into().unwrap())
        } else {
            u32::from_le_bytes(field.try_into().unwrap())
        }
    };
    let format = word(2); // 2 = ZPixmap
    let depth = word(3);
    let width = word(4);
    let height = word(5);
    let xoffset = word(6);
    let byte_order = word(7); // 0 = LSB first, 1 = MSB first
    let bits_per_pixel = word(11);
    let bytes_per_line = word(12) as usize;
    let (red_mask, green_mask, blue_mask) = (word(14), word(15), word(16));
    if format != 2 {
        return Err(format!("unsupported xwd pixmap format {format}"));
    }
    if bits_per_pixel != 32 || (depth != 24 && depth != 32) {
        return Err(format!("unsupported xwd depth {depth} at {bits_per_pixel} bpp"));
    }
    if width == 0 || height == 0 || width > 8192 || height > 8192 || u64::from(width) * u64::from(height) > 16_777_216 {
        return Err("xwd dimensions are out of bounds".to_string());
    }
    if xoffset != 0 {
        return Err("unsupported xwd xoffset".to_string());
    }
    if bytes_per_line < width as usize * 4 {
        return Err("xwd bytes-per-line is too small".to_string());
    }
    let need = 100usize.checked_add(bytes_per_line.checked_mul(height as usize).ok_or("xwd size overflow")?).ok_or("xwd size overflow")?;
    if bytes.len() < need {
        return Err("xwd pixel data is truncated".to_string());
    }
    let channel = |mask: u32| -> Result<(u32, u32, u32), String> {
        let bits = mask.count_ones();
        if bits == 0 || bits > 32 {
            return Err("xwd color mask is missing".to_string());
        }
        let max = if bits == 32 { u32::MAX } else { (1u32 << bits) - 1 };
        Ok((mask.trailing_zeros(), bits, max))
    };
    let (red_shift, _red_bits, red_max) = channel(red_mask)?;
    let (green_shift, _green_bits, green_max) = channel(green_mask)?;
    let (blue_shift, _blue_bits, blue_max) = channel(blue_mask)?;
    let extract = |pixel: u32, shift: u32, max: u32| -> u8 {
        let value = (pixel >> shift) & max;
        ((u64::from(value) * 255 + u64::from(max) / 2) / u64::from(max)) as u8
    };
    let mut rgba = vec![0u8; (width as usize) * (height as usize) * 4];
    for y in 0..height as usize {
        let row = 100 + y * bytes_per_line;
        for x in 0..width as usize {
            let offset = row + x * 4;
            let raw = &bytes[offset..offset + 4];
            let pixel = if byte_order == 1 {
                u32::from_be_bytes(raw.try_into().unwrap())
            } else {
                u32::from_le_bytes(raw.try_into().unwrap())
            };
            let out = (y * width as usize + x) * 4;
            rgba[out] = extract(pixel, red_shift, red_max);
            rgba[out + 1] = extract(pixel, green_shift, green_max);
            rgba[out + 2] = extract(pixel, blue_shift, blue_max);
            rgba[out + 3] = 255;
        }
    }
    Ok(NxFrame { width, height, rgba })
}

/// One synthetic-input operation for the private display. Key values are
/// X keysym names (`Return`, `a`, `Shift_L`, …) as `xdotool` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NxInputOp {
    Move { x: u32, y: u32 },
    ButtonDown(u8),
    ButtonUp(u8),
    KeyDown(String),
    KeyUp(String),
    Type(String),
}

/// Builds the `xdotool` argument tail for a batch of operations (one
/// process per batch). Pure, so the mapping is unit-testable.
pub fn xdotool_argv(ops: &[NxInputOp]) -> Vec<String> {
    let mut argv = Vec::new();
    for op in ops {
        match op {
            NxInputOp::Move { x, y } => argv.extend(["mousemove".to_string(), x.to_string(), y.to_string()]),
            NxInputOp::ButtonDown(button) => argv.extend(["mousedown".to_string(), button.to_string()]),
            NxInputOp::ButtonUp(button) => argv.extend(["mouseup".to_string(), button.to_string()]),
            NxInputOp::KeyDown(keysym) => argv.extend(["keydown".to_string(), keysym.clone()]),
            NxInputOp::KeyUp(keysym) => argv.extend(["keyup".to_string(), keysym.clone()]),
            NxInputOp::Type(text) => argv.extend(["type".to_string(), "--clearmodifiers".to_string(), text.clone()]),
        }
    }
    argv
}

/// Injects one batch of input operations into the private display.
pub async fn run_input(xdotool: &Path, display: &str, auth: &Path, ops: &[NxInputOp]) -> Result<(), String> {
    if ops.is_empty() {
        return Ok(());
    }
    let mut command = Command::new(xdotool);
    command
        .arg("--display")
        .arg(display)
        .args(xdotool_argv(ops))
        .env("XAUTHORITY", auth)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| format!("could not start xdotool: {error}"))?;
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(format!("xdotool exited with {status}")),
        Ok(Err(error)) => Err(format!("xdotool wait failed: {error}")),
        Err(_) => Err("xdotool timed out".to_string()),
    }
}

/// Maps the viewer's selection index to the X selection name: 0 is the
/// clipboard, 1 is the primary selection (x2goclient's convention).
pub fn nx_selection_name(selection: u32) -> Option<&'static str> {
    match selection {
        0 => Some("clipboard"),
        1 => Some("primary"),
        _ => None,
    }
}

/// Writes UTF-8 text into a selection on the private display via `xclip`.
/// `xclip` holds the selection in its daemonized child, which outlives
/// this call — the session's Xvfb auth file must stay readable until the
/// viewer ends (it lives in the session directory).
pub async fn clipboard_write(xclip: &Path, display: &str, auth: &Path, selection: u32, text: &str) -> Result<(), String> {
    let name = nx_selection_name(selection).ok_or_else(|| "invalid clipboard selection".to_string())?;
    let mut command = Command::new(xclip);
    command
        .args(["-selection", name, "-i"])
        .env("DISPLAY", display)
        .env_remove("WAYLAND_DISPLAY")
        .env("XAUTHORITY", auth)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| format!("could not start xclip: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes()).await;
    }
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(format!("xclip exited with {status}")),
        Ok(Err(error)) => Err(format!("xclip wait failed: {error}")),
        Err(_) => Err("xclip timed out".to_string()),
    }
}

/// Reads a selection's UTF-8 text via `xclip -o`. Empty, oversized or
/// non-UTF-8 selections read as `None` (nothing safe to mirror).
pub async fn clipboard_read(xclip: &Path, display: &str, auth: &Path, selection: u32, max_bytes: usize) -> Result<Option<String>, String> {
    let name = nx_selection_name(selection).ok_or_else(|| "invalid clipboard selection".to_string())?;
    let mut command = Command::new(xclip);
    command
        .args(["-selection", name, "-o"])
        .env("DISPLAY", display)
        .env_remove("WAYLAND_DISPLAY")
        .env("XAUTHORITY", auth)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| format!("could not start xclip: {error}"))?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let read = tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk).await {
                Ok(0) => break,
                Ok(count) => {
                    buf.extend_from_slice(&chunk[..count]);
                    if buf.len() > max_bytes {
                        return Ok(None);
                    }
                }
                Err(error) => return Err(format!("xclip read failed: {error}")),
            }
        }
        Ok(Some(buf))
    })
    .await;
    let bytes = match read {
        Ok(Ok(Some(bytes))) => bytes,
        Ok(Ok(None)) => return Ok(None),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("xclip read timed out".to_string()),
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Some(text)),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xwd_header(big_endian: bool, width: u32, height: u32, bytes_per_line: u32, byte_order: u32) -> Vec<u8> {
        let mut words = [0u32; 25];
        words[0] = 100;
        words[1] = 7;
        words[2] = 2; // ZPixmap
        words[3] = 24;
        words[4] = width;
        words[5] = height;
        words[7] = byte_order;
        words[11] = 32;
        words[12] = bytes_per_line;
        words[13] = 4; // TrueColor
        words[14] = 0x00ff0000;
        words[15] = 0x0000ff00;
        words[16] = 0x000000ff;
        let mut out = Vec::with_capacity(100);
        for word in words {
            out.extend_from_slice(&if big_endian { word.to_be_bytes() } else { word.to_le_bytes() });
        }
        out
    }

    #[test]
    fn xwd_le_and_be_headers_parse_to_rgba() {
        // 2x1, BGRX pixels in LSB order: blue pixel, red pixel.
        for big_endian in [false, true] {
            let mut bytes = xwd_header(big_endian, 2, 1, 8, 0);
            for pixel in [0x00ff0000u32, 0x000000ff] {
                bytes.extend_from_slice(&pixel.to_le_bytes());
            }
            let frame = parse_xwd(&bytes).expect("parse xwd");
            assert_eq!((frame.width, frame.height), (2, 1));
            // masks: red 0xff0000 → first pixel is red-dominant in value terms
            assert_eq!(frame.rgba, vec![255, 0, 0, 255, 0, 0, 255, 255]);
        }
    }

    #[test]
    fn xwd_row_padding_and_truncation_are_handled() {
        let mut bytes = xwd_header(false, 1, 2, 8, 0);
        bytes.extend_from_slice(&0x0000ff00u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // row padding
        bytes.extend_from_slice(&0x00ffffffu32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let frame = parse_xwd(&bytes).expect("parse padded xwd");
        assert_eq!(frame.rgba, vec![0, 255, 0, 255, 255, 255, 255, 255]);
        assert!(parse_xwd(&bytes[..bytes.len() - 1]).is_err(), "truncated data must fail");
        assert!(parse_xwd(&bytes[..50]).is_err(), "truncated header must fail");
    }

    #[test]
    fn xwd_rejects_unsupported_shapes() {
        let mut bytes = xwd_header(false, 1, 1, 4, 0);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let mut bad = bytes.clone();
        bad[3 * 4..3 * 4 + 4].copy_from_slice(&8u32.to_le_bytes()); // depth 8
        assert!(parse_xwd(&bad).is_err());
        let mut bad = bytes.clone();
        bad[2 * 4..2 * 4 + 4].copy_from_slice(&1u32.to_le_bytes()); // XYBitmap
        assert!(parse_xwd(&bad).is_err());
    }

    #[test]
    fn xdotool_argv_maps_each_operation() {
        let ops = vec![
            NxInputOp::Move { x: 10, y: 20 },
            NxInputOp::ButtonDown(1),
            NxInputOp::ButtonUp(1),
            NxInputOp::KeyDown("Return".into()),
            NxInputOp::Type("héllo".into()),
        ];
        assert_eq!(
            xdotool_argv(&ops),
            vec![
                "mousemove", "10", "20", "mousedown", "1", "mouseup", "1", "keydown", "Return", "type",
                "--clearmodifiers", "héllo",
            ]
        );
    }

    #[test]
    fn selection_names_map_the_viewer_index() {
        assert_eq!(nx_selection_name(0), Some("clipboard"));
        assert_eq!(nx_selection_name(1), Some("primary"));
        assert_eq!(nx_selection_name(2), None);
    }

    #[test]
    fn xauth_file_shape_is_one_wild_entry() {
        let dir = std::env::temp_dir().join(format!("sshboss-xauth-test-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("xauth");
        create_xauth_file(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(u16::from_be_bytes(bytes[0..2].try_into().unwrap()), u16::MAX);
        fn field<'a>(bytes: &'a [u8], offset: &mut usize) -> &'a [u8] {
            let len = u16::from_be_bytes(bytes[*offset..*offset + 2].try_into().unwrap()) as usize;
            *offset += 2;
            let data = &bytes[*offset..*offset + len];
            *offset += len;
            data
        }
        let mut offset = 2usize;
        assert_eq!(field(&bytes, &mut offset), b"");
        assert_eq!(field(&bytes, &mut offset), b"");
        assert_eq!(field(&bytes, &mut offset), b"MIT-MAGIC-COOKIE-1");
        assert_eq!(field(&bytes, &mut offset).len(), 16);
        assert_eq!(offset, bytes.len());
    }
}

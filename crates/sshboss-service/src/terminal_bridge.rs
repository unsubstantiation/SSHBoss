//! Embedded SSH shell bridge multiplexed over a tab's pooled `SshConnection`.
//!
//! Two consumers read the same shell. The ring buffer keeps the raw bytes so
//! a window can ask for them after an offset. The [`TerminalScreen`] is the
//! parsed state of the same bytes: the VT stream is fed to it as it arrives,
//! so a window can be handed cells and a cursor instead of a byte history and
//! a second emulator. Emulating once, here, is what lets two windows show the
//! same terminal.
//!
//! The ring stays because it is the only thing that can answer "what did I miss
//! while no window was open", and because a screen that has scrolled away its
//! history cannot be replayed from the grid.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sshboss_proto::mosh::{
    start_mosh_session_with_mode, HostOp, MoshPortSpec, MoshSessionEvent,
    MoshSessionHandle, MoshUdpMode,
};
use sshboss_proto::ssh::{PtyShellEvent, PtyShellHandle, SshConnection};
use sshboss_proto::telnet::{TelnetEvent, TelnetSession, TelnetSessionHandle};
use sshboss_terminal::{Size, TerminalScreen};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub const DEFAULT_TERMINAL_BUFFER_LIMIT: usize = 256 * 1024;

// Terminal output is untrusted. This is deliberately opt-in: even this exact
// sudo prompt can be forged by any program running on the remote host.
struct SudoPasswordResponder {
    password: Zeroizing<String>,
    prompt: Vec<u8>,
    output_tail: Vec<u8>,
    armed: bool,
}

impl SudoPasswordResponder {
    fn new(username: &str, password: String) -> Option<Self> {
        let password = Zeroizing::new(password);
        if username.is_empty() || username.chars().any(char::is_control)
            || password.is_empty() || password.chars().any(char::is_control) {
            return None;
        }
        Some(Self {
            password,
            prompt: format!("[sudo] password for {username}:").into_bytes(),
            output_tail: Vec::new(),
            armed: false,
        })
    }

    // Arm only on a user-submitted line. Never retry on a rejected password
    // until the user submits another line; startup output is never answered.
    fn input(&mut self, data: &[u8]) {
        if data.iter().any(|b| *b == b'\r' || *b == b'\n') {
            self.armed = true;
            self.output_tail.clear();
        }
        if data.contains(&3) { self.armed = false; self.output_tail.clear(); }
    }

    fn output(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if !self.armed { return None; }
        self.output_tail.extend_from_slice(data);
        if self.output_tail.len() > self.prompt.len() + 8 {
            let excess = self.output_tail.len() - (self.prompt.len() + 8);
            self.output_tail.drain(..excess);
        }
        let tail = self.output_tail.strip_suffix(b" ").unwrap_or(&self.output_tail);
        if tail.ends_with(&self.prompt) {
            self.armed = false;
            self.output_tail.clear();
            let mut response = self.password.as_bytes().to_vec();
            response.push(b'\n');
            return Some(response);
        }
        None
    }
}

struct TerminalRingState {
    buffer: Vec<u8>,
    dropped: u64,
    alive: bool,
    exit_code: Option<i32>,
    /// Why the session is no longer alive, when the server said why. A
    /// refused shell and a shell that exited are both "not alive"; only one
    /// of them is something the person at the keyboard can act on.
    failure: Option<String>,
    cols: u32,
    rows: u32,
}

#[derive(Clone)]
enum TerminalTransportHandle {
    Ssh(PtyShellHandle),
    Mosh(MoshSessionHandle),
    /// A plain Telnet stream: bytes only, with no pseudo-terminal to size.
    Telnet(TelnetSessionHandle),
}

impl TerminalTransportHandle {
    fn kind_str(&self) -> &'static str {
        match self {
            Self::Ssh(_) => "ssh",
            Self::Mosh(_) => "mosh",
            Self::Telnet(_) => "telnet",
        }
    }

    fn mosh_udp_port(&self) -> Option<u16> {
        match self {
            Self::Ssh(_) | Self::Telnet(_) => None,
            Self::Mosh(h) => Some(h.server_addr.port()),
        }
    }

    fn write_bytes(&self, data: Vec<u8>) -> bool {
        match self {
            Self::Ssh(h) => h.write_bytes(data).is_ok(),
            Self::Mosh(h) => h.write_bytes(data).is_ok(),
            Self::Telnet(h) => h.write_bytes(data).is_ok(),
        }
    }

    fn resize(&self, cols: u32, rows: u32) -> bool {
        match self {
            Self::Ssh(h) => h.resize(cols, rows).is_ok(),
            Self::Mosh(h) => h.resize(cols, rows).is_ok(),
            // A Telnet stream has no PTY; the size is remembered for the
            // window-size subnegotiation when the server asks for one.
            Self::Telnet(h) => h.resize(cols, rows).is_ok(),
        }
    }

    fn close(&self) {
        match self {
            Self::Ssh(h) => h.close(),
            Self::Mosh(h) => h.close(),
            Self::Telnet(h) => h.close(),
        }
    }
}

fn apply_mosh_ops_to_screen(screen: &mut TerminalScreen, ops: &[HostOp], out_bytes: &mut Vec<u8>) {
    for op in ops {
        match op {
            HostOp::HostBytes(bytes) => {
                if !bytes.is_empty() {
                    screen.advance(bytes);
                    // mosh-server runs its own authoritative VT emulator on the remote PTY;
                    // discard any local query replies so they are never echoed as user keystrokes.
                    let _ = screen.take_replies();
                    out_bytes.extend_from_slice(bytes);
                }
            }
            HostOp::Resize { width, height } => {
                screen.resize(Size::new(usize::from(*width).max(1), usize::from(*height).max(1)));
            }
            HostOp::EchoAck(_) => {}
        }
    }
}

#[derive(Clone)]
pub struct EmbeddedTerminal {
    pub id: String,
    pub tab_id: u64,
    buffer_limit: usize,
    handle: TerminalTransportHandle,
    sudo: Option<Arc<Mutex<SudoPasswordResponder>>>,
    ring: Arc<Mutex<TerminalRingState>>,
    /// The parsed screen, shared so a window can paint without owning the
    /// shell. `None` only if the terminal was built with a size no screen can
    /// have, which `open_over_ssh` refuses up front.
    screen: Arc<Mutex<Option<TerminalScreen>>>,
}

impl EmbeddedTerminal {
    /// The size asked for, or the default when no screen can have it.
    fn initial_size(cols: u32, rows: u32) -> (u32, u32) {
        (
            if (1..=1000).contains(&cols) { cols } else { 100 },
            if (1..=1000).contains(&rows) { rows } else { 30 },
        )
    }

    /// The terminal around a shell that is already running on `handle`.
    fn new(
        id: String,
        tab_id: u64,
        handle: TerminalTransportHandle,
        (cols, rows): (u32, u32),
        initial_dir: Option<&str>,
        sudo_credentials: Option<(String, String)>,
    ) -> Self {
        if let Some(dir) = initial_dir.map(str::trim).filter(|s| !s.is_empty() && *s != "~") {
            let escaped = dir.replace('\'', "'\\''");
            handle.write_bytes(format!("cd -- '{escaped}' 2>/dev/null\n").into_bytes());
        }
        Self {
            id,
            tab_id,
            buffer_limit: DEFAULT_TERMINAL_BUFFER_LIMIT,
            handle,
            sudo: sudo_credentials
                .and_then(|(user, password)| SudoPasswordResponder::new(&user, password))
                .map(|responder| Arc::new(Mutex::new(responder))),
            ring: Arc::new(Mutex::new(TerminalRingState {
                buffer: Vec::new(),
                dropped: 0,
                alive: true,
                exit_code: None,
                failure: None,
                cols,
                rows,
            })),
            screen: Arc::new(Mutex::new(TerminalScreen::new(Size::new(cols as usize, rows as usize)).ok())),
        }
    }

    /// Answer a sudo prompt in `bytes` when the user asked for that.
    fn answer_sudo(&self, bytes: &[u8]) {
        let Some(responder) = &self.sudo else { return };
        let response = responder.lock().ok().and_then(|mut responder| responder.output(bytes));
        if let Some(response) = response {
            self.handle.write_bytes(response);
        }
    }

    /// Keep output for the page's poll, counting the bytes that no longer fit.
    fn keep_output(&self, bytes: &[u8]) {
        let mut ring = self.ring.lock().expect("terminal ring mutex");
        ring.buffer.extend_from_slice(bytes);
        let excess = ring.buffer.len().saturating_sub(self.buffer_limit);
        ring.buffer.drain(0..excess);
        ring.dropped += excess as u64;
    }

    /// The shell ended: with `failure` when the server said why.
    fn mark_closed(&self, failure: Option<String>) {
        let mut ring = self.ring.lock().expect("terminal ring mutex");
        ring.alive = false;
        ring.exit_code.get_or_insert(if failure.is_some() { 1 } else { 0 });
        ring.failure = failure;
    }

    pub async fn open_over_ssh(
        id: String,
        tab_id: u64,
        ssh: &Arc<SshConnection>,
        cols: u32,
        rows: u32,
        initial_dir: Option<&str>,
        sudo_credentials: Option<(String, String)>,
    ) -> Result<Self, String> {
        let size = Self::initial_size(cols, rows);
        let (handle, mut rx) = ssh
            .open_pty_shell_session("xterm-256color", size.0, size.1)
            .await
            .map_err(|e| e.to_string())?;
        let terminal = Self::new(id, tab_id, TerminalTransportHandle::Ssh(handle), size, initial_dir, sudo_credentials);

        // The replies a screen owes its program go back down the same channel
        // the output came up, so the reader task needs the terminal too.
        let reader = terminal.clone();
        tokio::spawn(async move {
            while let Some(evt) = rx.recv().await {
                match evt {
                    PtyShellEvent::Data(bytes) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        reader.answer_sudo(&bytes);
                        // Parse before storing: the screen is the authority on
                        // what the terminal shows, and a program waiting for a
                        // reply to a cursor-position query is waiting on this
                        // call.
                        if let Ok(mut slot) = reader.screen.lock() {
                            if let Some(screen) = slot.as_mut() {
                                screen.advance(&bytes);
                                let replies = screen.take_replies();
                                if !replies.is_empty() {
                                    reader.handle.write_bytes(replies);
                                }
                            }
                        }
                        reader.keep_output(&bytes);
                    }
                    PtyShellEvent::ExitStatus(code) => {
                        reader.ring.lock().expect("terminal ring mutex").exit_code = Some(code as i32);
                    }
                    PtyShellEvent::Failed(reason) => {
                        reader.mark_closed(Some(reason));
                        break;
                    }
                    PtyShellEvent::Closed => {
                        reader.mark_closed(None);
                        break;
                    }
                }
            }
        });
        Ok(terminal)
    }

    /// A terminal over a Telnet stream. There is no remote PTY to run the
    /// initial-directory command in, so that argument is unused here.
    pub async fn open_over_telnet(
        id: String,
        tab_id: u64,
        session: &TelnetSession,
        cols: u32,
        rows: u32,
    ) -> Result<Self, String> {
        let size = Self::initial_size(cols, rows);
        let (handle, mut rx) = session
            .open_stream(size.0 as u16, size.1 as u16)
            .await
            .map_err(|e| e.to_string())?;
        let terminal = Self::new(
            id,
            tab_id,
            TerminalTransportHandle::Telnet(handle),
            size,
            None,
            None,
        );

        // The replies a screen owes its program go back down the same stream
        // the output came up, so the reader task needs the terminal too.
        let reader = terminal.clone();
        tokio::spawn(async move {
            while let Some(evt) = rx.recv().await {
                match evt {
                    TelnetEvent::Data(bytes) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        if let Ok(mut slot) = reader.screen.lock() {
                            if let Some(screen) = slot.as_mut() {
                                screen.advance(&bytes);
                                let replies = screen.take_replies();
                                if !replies.is_empty() {
                                    reader.handle.write_bytes(replies);
                                }
                            }
                        }
                        reader.keep_output(&bytes);
                    }
                    TelnetEvent::Closed(reason) => {
                        reader.mark_closed(reason);
                        break;
                    }
                }
            }
        });
        Ok(terminal)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_over_mosh(
        id: String,
        tab_id: u64,
        ssh: &Arc<SshConnection>,
        host: &str,
        port_spec: Option<MoshPortSpec>,
        cols: u32,
        rows: u32,
        initial_dir: Option<&str>,
        sudo_credentials: Option<(String, String)>,
        needs_relay: bool,
    ) -> Result<Self, String> {
        let size = Self::initial_size(cols, rows);
        let mode = if needs_relay { MoshUdpMode::Relay } else { MoshUdpMode::Direct };
        let (handle, mut rx) = start_mosh_session_with_mode(
            ssh,
            host,
            port_spec,
            size.0 as u16,
            size.1 as u16,
            Duration::from_secs(4),
            mode,
        )
        .await
        .map_err(|e| e.to_string())?;
        let terminal = Self::new(id, tab_id, TerminalTransportHandle::Mosh(handle), size, initial_dir, sudo_credentials);

        let reader = terminal.clone();
        tokio::spawn(async move {
            // mosh-server state 0 starts at 80x24 before applying our initial Resize.
            let mut anchor_screen =
                TerminalScreen::with_scrollback(Size::new(80, 24), 0).ok();
            let mut scratch_bytes = Vec::new();

            while let Some(evt) = rx.recv().await {
                scratch_bytes.clear();
                match evt {
                    MoshSessionEvent::AdvanceAnchor(ops) => {
                        if let Some(anchor) = anchor_screen.as_mut() {
                            let mut ignored = Vec::new();
                            apply_mosh_ops_to_screen(anchor, &ops, &mut ignored);
                        }
                    }
                    MoshSessionEvent::Incremental(ops) => {
                        if let Ok(mut slot) = reader.screen.lock() {
                            if let Some(live) = slot.as_mut() {
                                apply_mosh_ops_to_screen(live, &ops, &mut scratch_bytes);
                            }
                        }
                        if !scratch_bytes.is_empty() {
                            reader.answer_sudo(&scratch_bytes);
                            reader.keep_output(&scratch_bytes);
                        }
                    }
                    MoshSessionEvent::RebranchFromAnchor(ops) => {
                        if let Some(anchor) = anchor_screen.as_ref() {
                            let base_vt = anchor.to_vt_snapshot();
                            let target_size = reader.ring
                                .lock()
                                .map(|g| Size::new(g.cols as usize, g.rows as usize))
                                .unwrap_or_else(|_| anchor.size());
                            if let Ok(mut rebuilt) = TerminalScreen::new(anchor.size()) {
                                rebuilt.advance(&base_vt);
                                let _ = rebuilt.take_replies();
                                apply_mosh_ops_to_screen(&mut rebuilt, &ops, &mut scratch_bytes);
                                rebuilt.resize(target_size);
                                let full_vt = rebuilt.to_vt_snapshot();
                                if let Ok(mut slot) = reader.screen.lock() {
                                    *slot = Some(rebuilt);
                                }
                                reader.keep_output(&full_vt);
                            }
                        }
                    }
                    MoshSessionEvent::Closed => {
                        reader.mark_closed(None);
                        break;
                    }
                }
            }
        });
        Ok(terminal)
    }

    pub fn transport_kind(&self) -> &'static str {
        self.handle.kind_str()
    }

    pub fn mosh_udp_port(&self) -> Option<u16> {
        self.handle.mosh_udp_port()
    }

    pub fn poll(&self, after: u64) -> (Vec<u8>, u64, bool, Option<i32>) {
        let g = self.ring.lock().expect("terminal ring mutex");
        let total = g.dropped + g.buffer.len() as u64;
        let data = if after >= total {
            Vec::new()
        } else if after <= g.dropped {
            g.buffer.clone()
        } else {
            let start = (after - g.dropped) as usize;
            g.buffer[start..].to_vec()
        };
        (data, total, g.alive, g.exit_code)
    }

    pub fn resize(&self, cols: u32, rows: u32) -> bool {
        if !(1..=1000).contains(&cols) || !(1..=1000).contains(&rows) {
            return false;
        }
        if let Ok(mut g) = self.ring.lock() {
            g.cols = cols;
            g.rows = rows;
        }
        // The parsed grid has to follow the PTY, or a program that redraws for
        // the new width is parsed into the old one and the screen and the
        // shell disagree about where the cursor is. The guard is a named
        // binding: a temporary dropped at the end of the `if let` would end the
        // borrow while the screen is still in use.
        if let Ok(mut slot) = self.screen.lock() {
            if let Some(screen) = slot.as_mut() {
                screen.resize(Size::new(cols as usize, rows as usize));
            }
        }
        self.handle.resize(cols, rows)
    }

    pub fn write(&self, data: &[u8]) -> bool {
        if data.is_empty() {
            return self.is_alive();
        }
        if let Some(responder) = &self.sudo {
            if let Ok(mut responder) = responder.lock() { responder.input(data); }
        }
        self.handle.write_bytes(data.to_vec())
    }

    pub fn is_alive(&self) -> bool {
        self.ring
            .lock()
            .map(|g| g.alive)
            .unwrap_or(false)
    }

    pub fn dimensions(&self) -> (u32, u32) {
        self.ring
            .lock()
            .map(|g| (g.cols, g.rows))
            .unwrap_or((100, 30))
    }

    /// Why the session ended, when the server refused it. `None` for a shell
    /// that ran and finished, which needs no explanation.
    pub fn failure(&self) -> Option<String> {
        self.ring
            .lock()
            .map(|g| g.failure.clone())
            .unwrap_or(None)
    }

    pub fn buffer_limit(&self) -> usize {
        self.buffer_limit
    }

    /// The parsed screen, locked for the caller.
    ///
    /// A window paints from this rather than from the byte ring: the bytes are
    /// the history, the screen is what is on it. The guard is short-lived on
    /// both sides - the reader task holds it only for the length of one parse -
    /// so a paint never waits behind a transfer.
    pub fn with_screen<T>(&self, read: impl FnOnce(&mut TerminalScreen) -> T) -> Option<T> {
        let mut slot = self.screen.lock().ok()?;
        slot.as_mut().map(read)
    }

    pub fn close(&self) {
        self.handle.close();
        if let Ok(mut g) = self.ring.lock() {
            g.alive = false;
        }
    }
}

#[derive(Default)]
pub struct TerminalRegistry {
    next_id: u64,
    terminals: BTreeMap<String, EmbeddedTerminal>,
}

impl TerminalRegistry {
    pub fn allocate_id(&mut self) -> String {
        self.next_id += 1;
        format!("term-{}", self.next_id)
    }

    pub fn insert(&mut self, term: EmbeddedTerminal) {
        self.terminals.insert(term.id.clone(), term);
    }

    pub fn get(&self, id: &str) -> Option<EmbeddedTerminal> {
        self.terminals.get(id).cloned()
    }

    pub fn close(&mut self, id: &str) -> bool {
        if let Some(term) = self.terminals.remove(id) {
            term.close();
            true
        } else {
            false
        }
    }

    /// One summary per open terminal, in the order they were opened.
    pub fn summaries(&self) -> Vec<Value> {
        self.terminals
            .values()
            .map(|term| {
                let (cols, rows) = term.dimensions();
                let title = term
                    .with_screen(|screen| screen.title())
                    .flatten()
                    .filter(|title| !title.is_empty());
                json!({
                    "terminal": term.id,
                    "tab": term.tab_id,
                    "transport": term.transport_kind(),
                    "cols": cols,
                    "rows": rows,
                    "alive": term.is_alive(),
                    "title": title,
                })
            })
            .collect()
    }

    pub fn close_for_tab(&mut self, tab_id: u64) {
        let ids: Vec<String> = self
            .terminals
            .iter()
            .filter_map(|(k, v)| (v.tab_id == tab_id).then(|| k.clone()))
            .collect();
        for id in ids {
            self.close(&id);
        }
    }
}

#[cfg(test)]
mod sudo_password_tests {
    use super::SudoPasswordResponder;

    #[test]
    fn recognizes_split_prompt_only_after_input_and_once_per_submission() {
        let mut r = SudoPasswordResponder::new("alice", "secret".into()).unwrap();
        assert!(r.output(b"[sudo] password for alice: ").is_none());
        r.input(b"sudo apt update\r");
        assert!(r.output(b"[sudo] pass").is_none());
        assert_eq!(r.output(b"word for alice: "), Some(b"secret\n".to_vec()));
        assert!(r.output(b"[sudo] password for alice: ").is_none());
        r.input(b"sudo whoami\r");
        assert!(r.output(b"[sudo] password for bob: ").is_none());
        assert_eq!(r.output(b"[sudo] password for alice:"), Some(b"secret\n".to_vec()));
    }

    #[test]
    fn recognizes_prompt_split_at_every_byte_boundary() {
        let prompt = b"[sudo] password for alice: ";
        for split in 0..prompt.len() {
            let mut r = SudoPasswordResponder::new("alice", "secret".into()).unwrap();
            r.input(b"sudo true\r");
            let first = r.output(&prompt[..split]);
            let second = r.output(&prompt[split..]);
            assert_eq!(first.or(second), Some(b"secret\n".to_vec()), "split {split}");
        }
    }

    #[test]
    fn refuses_control_characters_and_cancels_on_control_c() {
        assert!(SudoPasswordResponder::new("alice", "bad\npassword".into()).is_none());
        assert!(SudoPasswordResponder::new("a\rb", "password".into()).is_none());
        let mut r = SudoPasswordResponder::new("alice", "password".into()).unwrap();
        r.input(b"sudo cmd\r");
        r.input(&[3]);
        assert!(r.output(b"[sudo] password for alice: ").is_none());
    }
}

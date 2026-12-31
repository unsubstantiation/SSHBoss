//! Telnet (RFC 854) session: an interactive terminal stream and nothing else.
//!
//! Telnet has no file operations, so this session implements [`RemoteSession`]
//! only so a Telnet tab can sit in the same tab table as every other protocol;
//! every operation it does not have is refused with
//! [`ProtoError::UnsupportedCapability`] naming the session's own scheme.
//!
//! The transport is the tab's normal proxy / SSH jump path:
//! - a direct connection goes through [`connect_stream_maybe_proxied`], which
//!   covers SOCKS4, SOCKS5, HTTP CONNECT, a telnet proxy and a local command;
//! - an SSH jump opens an in-memory `direct-tcpip` stream over the bastion
//!   (a relay-backed proxy is not used here, because it would put the Telnet
//!   bytes in a loopback socket instead of the tunnel the user configured).
//!
//! # Protocol
//!
//! The stream follows the Telnet specifications for a client terminal:
//!
//! - **NVT data (RFC 854).** Output is shown as received, with `IAC IAC`
//!   turned back into one `0xFF` and the `NUL` that pads a bare `CR` stripped.
//!   Typed bytes are escaped (`0xFF` becomes `IAC IAC`) and a carriage return
//!   is always followed by a line feed or a NUL, never left bare.
//! - **Option negotiation (RFC 1143 Q method).** Every `WILL`, `WONT`, `DO`
//!   and `DONT` goes through the per-option state machine in [`Negotiation`],
//!   so a duplicate or contradicting message is answered at most once and a
//!   refusal is never answered with a new request. Options this client does
//!   not implement are refused, not ignored.
//! - **SUPPRESS-GO-AHEAD (RFC 858)**, **ECHO (RFC 857)** and
//!   **TRANSMIT-BINARY (RFC 856)** are offered in both directions at open.
//!   The client never echoes what the server sends, so `DO ECHO` is refused;
//!   it accepts the server's `WILL ECHO` and prints what the server echoes.
//! - **NAWS (RFC 1073).** The client offers `WILL NAWS` at open, and once the
//!   server answers `DO NAWS` it sends the window size as
//!   `IAC SB 31 <cols> <rows> IAC SE`, again on every resize.
//! - **TERMINAL-TYPE (RFC 1091).** The client offers `WILL TTYPE` and answers
//!   the server's `IAC SB 24 1 IAC SE` with `IAC SB 24 0 xterm-256color IAC
//!   SE`; it never volunteers the name unprompted.
//! - **Commands.** `AYT` is answered with a short printable line, as RFC 854
//!   requires. `NOP`, `GA`, `DM`, `BRK`, `IP`, `AO`, `EC` and `EL` have no
//!   local effect on a terminal client and are consumed silently. `DM` is
//!   treated as a no-op rather than as the end of a Synch, because this client
//!   neither sends nor receives TCP urgent data (RFC 854: in normal mode a
//!   `DM` is a no-operation).
//!
//! Credentials (when a site stores a username/password) are written as one
//! `username` then `password` login line once the stream is up, after the
//! opening option offer; the server's prompts and replies travel through the
//! same stream.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sshboss_platform::AsyncStream;
use sshboss_types::{FileEntry, ProtocolScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::proxy::{connect_stream_maybe_proxied, ProxyConfig};
use crate::ssh::SshConnectConfig;
use crate::tunnel::SshJumpTunnel;
use crate::{ProtoError, RemoteSession};

// Telnet commands (RFC 854, "TELNET COMMAND STRUCTURE").
const IAC: u8 = 255;
const SE: u8 = 240;
const NOP: u8 = 241;
const DM: u8 = 242;
const BRK: u8 = 243;
const IP: u8 = 244;
const AO: u8 = 245;
const AYT: u8 = 246;
const EC: u8 = 247;
const EL: u8 = 248;
const GA: u8 = 249;
const SB: u8 = 250;
const WILL: u8 = 251;
const WONT: u8 = 252;
const DO: u8 = 253;
const DONT: u8 = 254;

/// Option code: TRANSMIT-BINARY (RFC 856).
const OPT_BINARY: u8 = 0;
/// Option code: ECHO (RFC 857).
const OPT_ECHO: u8 = 1;
/// Option code: SUPPRESS-GO-AHEAD (RFC 858).
const OPT_SGA: u8 = 3;
/// Option code: TERMINAL-TYPE (RFC 1091).
const OPT_TTYPE: u8 = 24;
/// Option code: NAWS, negotiate about window size (RFC 1073).
const OPT_NAWS: u8 = 31;

/// TERMINAL-TYPE subcommand: the name of the terminal (RFC 1091 §2).
const TTYPE_IS: u8 = 0;
/// TERMINAL-TYPE subcommand: a request to name it (RFC 1091 §2). Only the
/// server sends this one.
const TTYPE_SEND: u8 = 1;

/// The terminal type named to a server that has negotiated TERMINAL-TYPE. The
/// embedded terminal emulates xterm-256color, and the SSH path names the same
/// terminal to its server.
const TERMINAL_TYPE: &[u8] = b"xterm-256color";

/// The visible evidence shown when the server sends `IAC AYT` (RFC 854: "send
/// back to the NVT some visible (i.e., printable) evidence that the AYT was
/// received"). It is printed on this terminal and never sent to the server:
/// writing it into the stream would type it into whatever the server is
/// reading, a login prompt included.
const AYT_ANSWER: &[u8] = b"\r\n[Yes]\r\n";

// ---------------------------------------------------------------------------
// Option negotiation (RFC 1143, the Q method)
// ---------------------------------------------------------------------------

/// One side of one option (RFC 1143 §7). An option is in effect only when its
/// state is `Yes`; while it is `WantNo` or `WantYes` the exchange is still in
/// flight and the option must not be relied on yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QState {
    No,
    Yes,
    WantNo,
    WantYes,
}

/// The one-entry queue RFC 1143 §5 allows beside a `WantNo`/`WantYes` state:
/// nothing waiting, or a request for the state opposite to the one in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QFlag {
    Empty,
    Opposite,
}

/// Both sides of one option: `us` is whether this client performs it, `him`
/// whether the server does. The two are negotiated independently — `WILL` and
/// `WONT` speak about `us`, `DO` and `DONT` about `him` — which is what lets
/// RFC 858 and RFC 856 take effect in one direction before the other.
#[derive(Debug, Clone, Copy)]
struct OptionState {
    us: QState,
    usq: QFlag,
    him: QState,
    himq: QFlag,
}

impl OptionState {
    const EMPTY: Self = Self {
        us: QState::No,
        usq: QFlag::Empty,
        him: QState::No,
        himq: QFlag::Empty,
    };
}

/// Whether this client agrees to perform `option` on its own side: the answer
/// to a server's `DO`.
///
/// - SUPPRESS-GO-AHEAD: yes. A terminal sends single characters, not lines.
/// - TRANSMIT-BINARY: yes, so that UTF-8 text and every byte value pass.
/// - NAWS: yes, its window size is its own to report.
/// - TERMINAL-TYPE: yes, it knows what it emulates.
/// - ECHO: no. Echoing the server's output back at it would be an echo loop
///   (RFC 857 §5 warns about exactly that); the server echoes what it
///   receives, or nobody does.
fn accepts_our_side(option: u8) -> bool {
    matches!(option, OPT_SGA | OPT_BINARY | OPT_NAWS | OPT_TTYPE)
}

/// Whether this client agrees that the server may perform `option`: the
/// answer to a server's `WILL`.
///
/// - ECHO: yes — the server echoes what the keyboard sent.
/// - SUPPRESS-GO-AHEAD and TRANSMIT-BINARY: yes, the same options apply to
///   the server's own direction.
/// - NAWS and TERMINAL-TYPE: no. Those describe a terminal, which the server
///   is not; a `WILL` for them is refused with `DONT`.
fn accepts_his_side(option: u8) -> bool {
    matches!(option, OPT_ECHO | OPT_SGA | OPT_BINARY)
}

/// The state of every option on both sides, plus the RFC 1143 receive and
/// request tables that move it.
///
/// Only options this client implements ever reach `Yes`; a `WILL` or `DO` for
/// anything else is refused (`DONT`/`WONT`), and a `WONT` or `DONT` is never
/// answered, because RFC 854 requires both of those.
struct Negotiation {
    /// One entry per option code (0–255).
    options: [OptionState; 256],
}

impl Negotiation {
    fn new() -> Self {
        Self {
            options: [OptionState::EMPTY; 256],
        }
    }

    /// Whether `option` is in effect on one side (RFC 1143 §7: "An option is
    /// enabled if and only if its state is YES").
    fn in_effect(&self, option: u8, our_side: bool) -> bool {
        let state = self.options[usize::from(option)];
        (if our_side { state.us } else { state.him }) == QState::Yes
    }

    /// Handles `WILL <option>`: the server offers to perform it.
    ///
    /// RFC 1143 §7, "Upon receipt of WILL": an option that is off and that we
    /// agree to is turned on with `DO`, and one we do not agree to is refused
    /// with `DONT`; any other message that changes nothing is not answered.
    fn receive_will(&mut self, option: u8, out: &mut Vec<u8>) {
        let state = &mut self.options[usize::from(option)];
        match (state.him, state.himq) {
            (QState::No, _) => {
                if accepts_his_side(option) {
                    state.him = QState::Yes;
                    push_option_command(out, DO, option);
                } else {
                    push_option_command(out, DONT, option);
                }
            }
            // Already enabled: a repeated WILL changes nothing.
            (QState::Yes, _) => {}
            (QState::WantNo, QFlag::Empty) => state.him = QState::No,
            (QState::WantNo, QFlag::Opposite) => {
                state.him = QState::Yes;
                state.himq = QFlag::Empty;
            }
            (QState::WantYes, QFlag::Empty) => state.him = QState::Yes,
            (QState::WantYes, QFlag::Opposite) => {
                state.him = QState::WantNo;
                state.himq = QFlag::Empty;
                push_option_command(out, DONT, option);
            }
        }
    }

    /// Handles `WONT <option>`: the server will not perform it.
    ///
    /// RFC 1143 §7, "Upon receipt of WONT": disabling an enabled option is
    /// acknowledged with `DONT`; the rest changes state silently.
    fn receive_wont(&mut self, option: u8, out: &mut Vec<u8>) {
        let state = &mut self.options[usize::from(option)];
        match (state.him, state.himq) {
            (QState::No, _) => {}
            (QState::Yes, _) => {
                state.him = QState::No;
                push_option_command(out, DONT, option);
            }
            (QState::WantNo, QFlag::Empty) => state.him = QState::No,
            (QState::WantNo, QFlag::Opposite) => {
                state.him = QState::WantYes;
                state.himq = QFlag::Empty;
                push_option_command(out, DO, option);
            }
            (QState::WantYes, QFlag::Empty) => state.him = QState::No,
            (QState::WantYes, QFlag::Opposite) => {
                state.him = QState::No;
                state.himq = QFlag::Empty;
            }
        }
    }

    /// Handles `DO <option>`: the server asks this client to perform it.
    ///
    /// The same table as [`Self::receive_will`] with `DO`/`WILL` and
    /// `him`/`us` swapped, as RFC 1143 §7 directs.
    fn receive_do(&mut self, option: u8, out: &mut Vec<u8>) {
        let state = &mut self.options[usize::from(option)];
        match (state.us, state.usq) {
            (QState::No, _) => {
                if accepts_our_side(option) {
                    state.us = QState::Yes;
                    push_option_command(out, WILL, option);
                } else {
                    push_option_command(out, WONT, option);
                }
            }
            (QState::Yes, _) => {}
            (QState::WantNo, QFlag::Empty) => state.us = QState::No,
            (QState::WantNo, QFlag::Opposite) => {
                state.us = QState::Yes;
                state.usq = QFlag::Empty;
            }
            (QState::WantYes, QFlag::Empty) => state.us = QState::Yes,
            (QState::WantYes, QFlag::Opposite) => {
                state.us = QState::WantNo;
                state.usq = QFlag::Empty;
                push_option_command(out, WONT, option);
            }
        }
    }

    /// Handles `DONT <option>`: the server asks this client to stop.
    ///
    /// The same table as [`Self::receive_wont`] with the sides swapped.
    fn receive_dont(&mut self, option: u8, out: &mut Vec<u8>) {
        let state = &mut self.options[usize::from(option)];
        match (state.us, state.usq) {
            (QState::No, _) => {}
            (QState::Yes, _) => {
                state.us = QState::No;
                push_option_command(out, WONT, option);
            }
            (QState::WantNo, QFlag::Empty) => state.us = QState::No,
            (QState::WantNo, QFlag::Opposite) => {
                state.us = QState::WantYes;
                state.usq = QFlag::Empty;
                push_option_command(out, WILL, option);
            }
            (QState::WantYes, QFlag::Empty) => state.us = QState::No,
            (QState::WantYes, QFlag::Opposite) => {
                state.us = QState::No;
                state.usq = QFlag::Empty;
            }
        }
    }

    /// Asks the server to perform `option` (`DO`).
    ///
    /// RFC 1143 §4: an option already under negotiation is not negotiated
    /// again. A request made while one is in flight is remembered as the
    /// opposite of that negotiation (the queue) or cancelled by a repeat, and
    /// never sent.
    fn request_him_enable(&mut self, option: u8, out: &mut Vec<u8>) {
        if !accepts_his_side(option) {
            return;
        }
        let state = &mut self.options[usize::from(option)];
        match (state.him, state.himq) {
            (QState::No, _) => {
                state.him = QState::WantYes;
                push_option_command(out, DO, option);
            }
            (QState::WantNo, QFlag::Empty) => state.himq = QFlag::Opposite,
            (QState::WantYes, QFlag::Opposite) => state.himq = QFlag::Empty,
            // Already enabled, or already negotiating for it.
            _ => {}
        }
    }

    /// Offers to perform `option` on this client's side (`WILL`).
    fn request_our_enable(&mut self, option: u8, out: &mut Vec<u8>) {
        if !accepts_our_side(option) {
            return;
        }
        let state = &mut self.options[usize::from(option)];
        match (state.us, state.usq) {
            (QState::No, _) => {
                state.us = QState::WantYes;
                push_option_command(out, WILL, option);
            }
            (QState::WantNo, QFlag::Empty) => state.usq = QFlag::Opposite,
            (QState::WantYes, QFlag::Opposite) => state.usq = QFlag::Empty,
            _ => {}
        }
    }
}

/// Appends `IAC <command> <option>` to `out`.
fn push_option_command(out: &mut Vec<u8>, command: u8, option: u8) {
    out.push(IAC);
    out.push(command);
    out.push(option);
}

/// The options this client offers when a stream opens, in the order they are
/// sent.
///
/// The client speaks first because a server does not volunteer a window size
/// (RFC 1073 §6) or ask for a terminal type (RFC 1091 §5) until it knows the
/// client can answer. Every request goes through [`Negotiation`], so none can
/// duplicate one already in flight.
fn initial_negotiation(negotiation: &mut Negotiation) -> Vec<u8> {
    let mut out = Vec::new();
    negotiation.request_our_enable(OPT_SGA, &mut out);
    negotiation.request_our_enable(OPT_BINARY, &mut out);
    negotiation.request_our_enable(OPT_NAWS, &mut out);
    negotiation.request_our_enable(OPT_TTYPE, &mut out);
    negotiation.request_him_enable(OPT_SGA, &mut out);
    negotiation.request_him_enable(OPT_BINARY, &mut out);
    negotiation.request_him_enable(OPT_ECHO, &mut out);
    out
}

/// The NAWS subnegotiation for `cols` x `rows`: `IAC SB 31` then the width and
/// height as big-endian 16-bit numbers, then `IAC SE` (RFC 1073 §5). Every
/// `0xFF` byte is doubled, because `IAC` is the one byte data cannot carry
/// bare (RFC 854).
fn naws_payload(cols: u16, rows: u16) -> Vec<u8> {
    let mut out = vec![IAC, SB, OPT_NAWS];
    for byte in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
    out.push(IAC);
    out.push(SE);
    out
}

/// The `IAC SB 24 0 <name> IAC SE` reply (RFC 1091 §2), with every `0xFF` byte
/// in the name doubled per RFC 854.
fn terminal_type_is(name: &[u8]) -> Vec<u8> {
    let mut out = vec![IAC, SB, OPT_TTYPE, TTYPE_IS];
    for &byte in name {
        out.push(byte);
        if byte == IAC {
            out.push(IAC);
        }
    }
    out.push(IAC);
    out.push(SE);
    out
}

// ---------------------------------------------------------------------------
// Reading the server's byte stream
// ---------------------------------------------------------------------------

/// One complete token from the server's byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TelnetToken {
    /// Terminal output, with `IAC IAC` already turned back into one `0xFF`
    /// and the `NUL` after a bare `CR` already stripped.
    Data(Vec<u8>),
    /// A command: `WILL`/`WONT`/`DO`/`DONT` with the option they name, or a
    /// two-byte command such as `AYT` with `option: None`.
    Command { command: u8, option: Option<u8> },
    /// `IAC SB <option> <payload> IAC SE`, with `IAC IAC` inside the payload
    /// already turned back into one `0xFF`.
    Subnegotiation { option: u8, payload: Vec<u8> },
}

/// Reader for the server's Telnet byte stream.
///
/// `IAC` is the only byte that is special; every other byte is output, and a
/// doubled `IAC` stands for one literal `0xFF` (RFC 854). A command or a
/// subnegotiation split across TCP reads is held back until the rest of it
/// arrives, so neither a half command nor a half subnegotiation ever reaches
/// the terminal as text.
struct TelnetParser {
    /// Bytes received that have not yet been turned into a complete token.
    pending: Vec<u8>,
    /// Whether the last output byte was a `CR`, so a `NUL` right after it can
    /// be recognised as the padding RFC 854 puts after a bare carriage return.
    after_cr: bool,
}

impl TelnetParser {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            after_cr: false,
        }
    }

    /// Consumes `incoming` and returns the tokens it completed.
    ///
    /// `strip_cr_nul` is false once the server has negotiated TRANSMIT-BINARY:
    /// in binary mode every byte is data (RFC 856), so a `CR NUL` pair the
    /// server sent means both of those bytes and not one carriage return.
    fn feed(&mut self, incoming: &[u8], strip_cr_nul: bool) -> Vec<TelnetToken> {
        self.pending.extend_from_slice(incoming);
        let mut tokens = Vec::new();
        let mut data = Vec::new();
        let mut consumed = 0usize;
        while consumed < self.pending.len() {
            let bytes = &self.pending;
            let at = consumed;
            if bytes[at] != IAC {
                let byte = bytes[at];
                consumed += 1;
                if byte == 0 && self.after_cr && strip_cr_nul {
                    // The NUL that pads a bare CR is not text (RFC 854).
                    self.after_cr = false;
                    continue;
                }
                self.after_cr = byte == b'\r';
                data.push(byte);
                continue;
            }
            // `IAC` starts a command; the command byte may not have arrived.
            if at + 1 >= bytes.len() {
                break;
            }
            match bytes[at + 1] {
                IAC => {
                    // A doubled 0xFF is one literal 0xFF of output.
                    self.after_cr = false;
                    data.push(IAC);
                    consumed += 2;
                }
                SB => {
                    // `IAC SB <option> ... IAC SE`: wait until the terminator.
                    let Some(end) = subnegotiation_end(bytes, at) else {
                        break;
                    };
                    if !data.is_empty() {
                        tokens.push(TelnetToken::Data(std::mem::take(&mut data)));
                    }
                    tokens.push(parse_subnegotiation(&bytes[at..end]));
                    consumed = end;
                }
                command @ (WILL | WONT | DO | DONT) => {
                    // A three-byte option command; its option may not have
                    // arrived yet.
                    if at + 2 >= bytes.len() {
                        break;
                    }
                    if !data.is_empty() {
                        tokens.push(TelnetToken::Data(std::mem::take(&mut data)));
                    }
                    tokens.push(TelnetToken::Command {
                        command,
                        option: Some(bytes[at + 2]),
                    });
                    self.after_cr = false;
                    consumed += 3;
                }
                command => {
                    if !data.is_empty() {
                        tokens.push(TelnetToken::Data(std::mem::take(&mut data)));
                    }
                    tokens.push(TelnetToken::Command {
                        command,
                        option: None,
                    });
                    self.after_cr = false;
                    consumed += 2;
                }
            }
        }
        if !data.is_empty() {
            tokens.push(TelnetToken::Data(data));
        }
        self.pending.drain(..consumed);
        tokens
    }

    /// Reports the end of the stream: an incomplete command still pending is
    /// dropped rather than shown, because the bytes that remain are a command
    /// prefix (`IAC` and at most one or two bytes of a command), never text.
    fn finish(&mut self) -> Vec<TelnetToken> {
        self.pending.clear();
        self.after_cr = false;
        Vec::new()
    }
}

/// The index just past an `IAC SB ... IAC SE` subnegotiation that starts at
/// `at`, or `None` when the terminator has not arrived yet.
fn subnegotiation_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut j = at + 2;
    while j + 1 < bytes.len() {
        if bytes[j] == IAC {
            match bytes[j + 1] {
                IAC => j += 2,
                // `SE` ends the subnegotiation; any other command inside one
                // has no defined meaning, so it ends it too and the rest is
                // dropped rather than guessed at.
                _ => return Some(j + 2),
            }
        } else {
            j += 1;
        }
    }
    None
}

/// Decodes one complete `IAC SB <option> <payload> IAC SE` sequence. The
/// payload has `IAC IAC` turned back into one `0xFF`.
fn parse_subnegotiation(bytes: &[u8]) -> TelnetToken {
    let option = bytes.get(2).copied().unwrap_or(0);
    let mut payload = Vec::new();
    let mut j = 3usize;
    while j < bytes.len() {
        if bytes[j] == IAC {
            if bytes.get(j + 1) == Some(&IAC) {
                payload.push(IAC);
                j += 2;
            } else {
                break;
            }
        } else {
            payload.push(bytes[j]);
            j += 1;
        }
    }
    TelnetToken::Subnegotiation { option, payload }
}

/// Turns what the terminal's keyboard produced into the bytes a server reads.
///
/// - `0xFF` is sent as `IAC IAC`: `IAC` is the one byte the protocol reserves
///   and must be escaped in data (RFC 854, and RFC 856 keeps that rule in
///   binary mode).
/// - A carriage return is followed by a line feed when it ends a line, or by
///   nothing in binary mode, or by a NUL when it stands alone — RFC 854:
///   "'CR LF' must be treated as a single 'new line' ... the sequence 'CR NUL'
///   must be used where a carriage return alone is actually desired". A bare
///   CR is never sent in NVT mode.
/// - A line feed with no carriage return before it is still a new line, so it
///   is sent as `CR LF`.
///
/// Whether a carriage return ends a line depends on the byte after it, and a
/// key press is one `write_bytes` call, so a trailing `CR` is held until the
/// next call or [`Self::flush_line`]. Once TRANSMIT-BINARY is in effect in this
/// client's sending direction, every byte but `IAC` is data (RFC 856) and the
/// Enter key's `CR` goes out alone.
#[derive(Debug)]
struct NvtEncoder {
    /// Whether TRANSMIT-BINARY is in effect for the bytes we send.
    transmit_binary: bool,
    /// A `CR` at the end of the previous call, waiting to learn whether a line
    /// feed follows it.
    pending_cr: bool,
}

impl NvtEncoder {
    fn new() -> Self {
        Self {
            transmit_binary: false,
            pending_cr: false,
        }
    }

    /// Bytes already sent cannot be taken back, so the mode switch is refused
    /// while a carriage return is still being held.
    fn set_transmit_binary(&mut self, transmit_binary: bool) -> Result<(), ()> {
        if self.pending_cr {
            return Err(());
        }
        self.transmit_binary = transmit_binary;
        Ok(())
    }

    /// Encodes `input` and appends the bytes to send to `out`.
    fn encode(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' {
                    // `CR LF` already: one new line, not a CR to pad.
                    out.extend_from_slice(b"\r\n");
                    continue;
                }
                // The CR stood alone, so NVT pads it (RFC 854).
                out.extend_from_slice(b"\r\0");
            }
            if byte == IAC {
                out.extend_from_slice(&[IAC, IAC]);
            } else if self.transmit_binary {
                out.push(byte);
            } else if byte == b'\r' {
                self.pending_cr = true;
            } else if byte == b'\n' {
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(byte);
            }
        }
    }

    /// Ends a burst of input: a held CR was not followed by a line feed, so it
    /// is a bare carriage return and is padded with NUL.
    fn flush_line(&mut self, out: &mut Vec<u8>) {
        if self.pending_cr {
            self.pending_cr = false;
            out.extend_from_slice(b"\r\0");
        }
    }
}

/// One login line: the stored user name or password, escaped like any data
/// and ended with `CR LF`.
///
/// A `CR` or `LF` inside a stored credential is dropped: the login is
/// line-oriented, and a value that contained a line break would otherwise
/// send a second line, which the server would read as another attempt.
fn encode_login_line(value: &[u8]) -> Vec<u8> {
    let mut encoder = NvtEncoder::new();
    let mut out = Vec::with_capacity(value.len() + 4);
    for &byte in value.iter().filter(|&&b| b != b'\r' && b != b'\n') {
        encoder.encode(&[byte], &mut out);
    }
    // The line always ends with CR LF, never with CR NUL, so any CR still
    // held is released into the padding before the line ending is appended.
    encoder.flush_line(&mut out);
    out.extend_from_slice(b"\r\n");
    out
}

// ---------------------------------------------------------------------------
// Reading the server's tokens
// ---------------------------------------------------------------------------

/// Handles the tokens one read produced: returns the bytes for the terminal
/// and the bytes to send back, having moved each option's state.
///
/// A token that changes an option takes effect for what follows it in the same
/// read: a server may send `IAC DO NAWS` and its first redraw in one packet,
/// and the redraw is then formatted for the size this client has reported.
fn handle_tokens(
    tokens: &[TelnetToken],
    negotiation: &mut Negotiation,
    cols: u16,
    rows: u16,
) -> (Vec<u8>, Vec<u8>) {
    let mut output = Vec::new();
    let mut replies = Vec::new();
    for token in tokens {
        match token {
            TelnetToken::Data(bytes) => output.extend_from_slice(bytes),
            TelnetToken::Command { command, option } => match option {
                Some(option) => match *command {
                    WILL => negotiation.receive_will(*option, &mut replies),
                    WONT => negotiation.receive_wont(*option, &mut replies),
                    DO => {
                        // The window size is owed the once, when NAWS takes
                        // effect (RFC 1073 §5). A repeated DO for an option
                        // that is already in effect changes nothing and gets
                        // nothing back (RFC 1143 §7).
                        let was_in_effect = negotiation.in_effect(*option, true);
                        negotiation.receive_do(*option, &mut replies);
                        if *option == OPT_NAWS
                            && !was_in_effect
                            && negotiation.in_effect(OPT_NAWS, true)
                        {
                            replies.extend_from_slice(&naws_payload(cols, rows));
                        }
                    }
                    DONT => negotiation.receive_dont(*option, &mut replies),
                    _ => {}
                },
                // The two-byte commands (RFC 854, "TELNET COMMAND STRUCTURE").
                None => match *command {
                    // Visible evidence, printed here rather than written into
                    // the server's input.
                    AYT => output.extend_from_slice(AYT_ANSWER),
                    // NOP and GA do nothing; with SUPPRESS-GO-AHEAD agreed a
                    // received GA is a NOP (RFC 858). DM ends a Synch, and
                    // this client uses no TCP urgent data, so outside urgent
                    // mode it is a no-op (RFC 854). BRK, IP and AO are for the
                    // far end's process control and EC/EL edit input this
                    // client does not buffer, so none of them has a local
                    // effect. RFC 854 defines no op for an unknown code either.
                    NOP | GA | DM | BRK | IP | AO | EC | EL => {}
                    _ => {}
                },
            },
            TelnetToken::Subnegotiation { option, payload } => {
                // Only the server sends TERMINAL-TYPE SEND, and the client may
                // answer only once the option is in effect (RFC 1091 §5:
                // "Terminal type information may not be sent spontaneously,
                // but only in response to a request"). A SEND that carries
                // anything but its one-byte qualifier is ignored.
                if *option == OPT_TTYPE
                    && payload.len() == 1
                    && payload[0] == TTYPE_SEND
                    && negotiation.in_effect(OPT_TTYPE, true)
                {
                    replies.extend_from_slice(&terminal_type_is(TERMINAL_TYPE));
                }
            }
        }
    }
    (output, replies)
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// A connection configuration for a Telnet session.
#[derive(Debug, Clone)]
pub struct TelnetConnectConfig {
    pub host: String,
    pub port: u16,
    /// Written to the server once, immediately after the terminal's stream is
    /// up. The server's prompts arrive through the stream itself.
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub proxy: Option<ProxyConfig>,
    pub timeout: Duration,
}

#[derive(Debug)]
enum TelnetCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Output/lifecycle events emitted by an active Telnet terminal stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelnetEvent {
    Data(Vec<u8>),
    /// The session ended. `reason` is present when the session failed with
    /// something the person at the keyboard can act on.
    Closed(Option<String>),
}

/// Cloneable sender handle controlling one Telnet terminal stream.
#[derive(Clone, Debug)]
pub struct TelnetSessionHandle {
    tx: mpsc::UnboundedSender<TelnetCommand>,
}

impl TelnetSessionHandle {
    pub fn write_bytes(&self, bytes: Vec<u8>) -> Result<(), ProtoError> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.tx
            .send(TelnetCommand::Write(bytes))
            .map_err(|_| ProtoError::Transport("Telnet session is closed.".to_string()))
    }

    pub fn resize(&self, cols: u32, rows: u32) -> Result<(), ProtoError> {
        self.tx
            .send(TelnetCommand::Resize {
                cols: cols.clamp(1, u32::from(u16::MAX)) as u16,
                rows: rows.clamp(1, u32::from(u16::MAX)) as u16,
            })
            .map_err(|_| ProtoError::Transport("Telnet session is closed.".to_string()))
    }

    pub fn close(&self) {
        let _ = self.tx.send(TelnetCommand::Close);
    }
}

/// Connected Telnet session.
///
/// `connect` proves the endpoint accepts a connection and keeps that stream
/// for the first terminal attached to the tab; the SSH jump tunnel (when there
/// is one) is held for the life of the session, the way the other relayed
/// protocols hold theirs, so it is not torn down while the terminal is using it.
pub struct TelnetSession {
    config: TelnetConnectConfig,
    target: String,
    jump: Option<SshJumpTunnel>,
    /// The stream `connect` opened to prove the endpoint answers. The first
    /// terminal takes it instead of making the server hand out a second one.
    pending_stream: std::sync::Mutex<Option<Box<dyn AsyncStream>>>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl TelnetSession {
    /// Opens the transport (through the configured proxy, or an SSH jump when
    /// one is set) and checks that it accepts a connection.
    pub async fn connect(
        cfg: TelnetConnectConfig,
        tunnel_ssh_cfg: Option<&SshConnectConfig>,
    ) -> Result<Self, ProtoError> {
        if cfg.host.trim().is_empty() || cfg.host == "*" {
            return Err(ProtoError::Transport(
                "Refusing empty or wildcard destination host.".to_string(),
            ));
        }
        if cfg.port == 0 {
            return Err(ProtoError::Transport(
                "Telnet requires a port (default 23).".to_string(),
            ));
        }
        let jump = match tunnel_ssh_cfg {
            Some(tunnel_cfg) => Some(SshJumpTunnel::connect(tunnel_cfg.clone()).await?),
            None => None,
        };
        let stream = Self::open_transport(&cfg, jump.as_ref()).await?;
        Ok(Self {
            target: format!("{}:{}", cfg.host, cfg.port),
            config: cfg,
            jump,
            pending_stream: std::sync::Mutex::new(Some(stream)),
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// One stream to the configured endpoint: an in-memory `direct-tcpip`
    /// channel over the jump tunnel, or the tab's proxy route.
    async fn open_transport(
        cfg: &TelnetConnectConfig,
        jump: Option<&SshJumpTunnel>,
    ) -> Result<Box<dyn AsyncStream>, ProtoError> {
        let open = async {
            match jump {
                Some(tunnel) => {
                    tunnel
                        .open_destination_stream(&cfg.host, cfg.port, 0)
                        .await
                        .map_err(|e| e.to_string())
                }
                None => {
                    connect_stream_maybe_proxied(&cfg.host, cfg.port, cfg.proxy.as_ref(), cfg.timeout)
                        .await
                        .map_err(|e| e.to_string())
                }
            }
        };
        // `connect_tcp_maybe_proxied` bounds its own dial (and `proxy.rs` words
        // the timeout error the same way); a jump tunnel's channel open is not
        // bounded there, so the one deadline covers both routes.
        let endpoint = format!("{}:{}", cfg.host, cfg.port);
        match tokio::time::timeout(cfg.timeout.max(Duration::from_secs(1)), open).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(ProtoError::Transport(error)),
            Err(_) => Err(ProtoError::Transport(format!(
                "Timed out connecting to {endpoint}."
            ))),
        }
    }

    /// Opens one interactive stream to the same endpoint this session reached.
    /// The jump tunnel (when there is one) is reused, and a proxy is applied
    /// exactly as it was at connect time.
    ///
    /// The stream is the session: once it has ended the tab is disconnected
    /// and a new stream is a new login, which the tab's own reconnect makes.
    pub async fn open_stream(
        &self,
        cols: u16,
        rows: u16,
    ) -> Result<(TelnetSessionHandle, mpsc::UnboundedReceiver<TelnetEvent>), ProtoError> {
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ProtoError::Transport(
                "The Telnet connection has ended; reconnect the session to open another terminal."
                    .to_string(),
            ));
        }
        let pending = self
            .pending_stream
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        let stream = match pending {
            Some(stream) => stream,
            None => Self::open_transport(&self.config, self.jump.as_ref()).await?,
        };
        let (username, password) = (
            self.config.username.clone(),
            self.config.password.as_ref().map(|p| p.to_string()),
        );
        Ok(start_telnet_stream(
            stream,
            username,
            password,
            cols.max(1),
            rows.max(1),
            Arc::clone(&self.closed),
        ))
    }

    pub fn target(&self) -> &str {
        &self.target
    }
}

/// Drives one Telnet stream: it negotiates options, writes what was typed as
/// NVT, sends the window size and terminal type when asked, and reports the
/// ending once.
fn start_telnet_stream(
    stream: Box<dyn AsyncStream>,
    username: Option<String>,
    password: Option<String>,
    cols: u16,
    rows: u16,
    closed: Arc<std::sync::atomic::AtomicBool>,
) -> (
    TelnetSessionHandle,
    mpsc::UnboundedReceiver<TelnetEvent>,
) {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<TelnetCommand>();
    let (evt_tx, evt_rx) = mpsc::unbounded_channel::<TelnetEvent>();
    let password = password.map(Zeroizing::new);

    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut parser = TelnetParser::new();
        let mut negotiation = Negotiation::new();
        let mut encoder = NvtEncoder::new();
        let mut cols = cols.max(1);
        let mut rows = rows.max(1);

        // The opening offer and the login lines travel in one write. A login
        // name and password are sent once, as soon as the stream is up,
        // without waiting for a prompt: a server that asks for them before it
        // prints anything would otherwise hold the session.
        let mut opening = initial_negotiation(&mut negotiation);
        if let Some(user) = username.as_deref().filter(|u| !u.is_empty()) {
            opening.extend_from_slice(&encode_login_line(user.as_bytes()));
        }
        if let Some(pass) = password.as_deref() {
            if !pass.is_empty() {
                opening.extend_from_slice(&encode_login_line(pass.as_bytes()));
            }
        }
        if writer.write_all(&opening).await.is_err() || writer.flush().await.is_err() {
            closed.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = evt_tx.send(TelnetEvent::Closed(Some(
                "The Telnet connection ended before the login could be sent.".to_string(),
            )));
            return;
        }
        // The password is not needed again; drop it before the read loop.
        drop(password);

        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                biased;
                read = reader.read(&mut buf) => {
                    match read {
                        Ok(0) => {
                            // A command cut off by the end of the stream is
                            // never shown as text.
                            let _ = parser.finish();
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = evt_tx.send(TelnetEvent::Closed(None));
                            break;
                        }
                        Ok(n) => {
                            // While the server has not agreed to transmit
                            // binary, a NUL padding a bare CR is stripped.
                            let strip_cr_nul = !negotiation.in_effect(OPT_BINARY, false);
                            let tokens = parser.feed(&buf[..n], strip_cr_nul);
                            let (output, replies) =
                                handle_tokens(&tokens, &mut negotiation, cols, rows);
                            // Our own direction of TRANSMIT-BINARY follows the
                            // server's DO/DONT in this same read, so the
                            // encoder is told before the next key press.
                            let _ = encoder
                                .set_transmit_binary(negotiation.in_effect(OPT_BINARY, true));
                            if !output.is_empty() {
                                let _ = evt_tx.send(TelnetEvent::Data(output));
                            }
                            if !replies.is_empty()
                                && (writer.write_all(&replies).await.is_err()
                                    || writer.flush().await.is_err())
                            {
                                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                                let _ = evt_tx.send(TelnetEvent::Closed(None));
                                break;
                            }
                        }
                        Err(error) => {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = evt_tx.send(TelnetEvent::Closed(Some(format!(
                                "The Telnet connection failed: {error}"
                            ))));
                            break;
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(TelnetCommand::Write(bytes)) => {
                            let mut out = Vec::with_capacity(bytes.len());
                            encoder.encode(&bytes, &mut out);
                            encoder.flush_line(&mut out);
                            if !out.is_empty()
                                && (writer.write_all(&out).await.is_err()
                                    || writer.flush().await.is_err())
                            {
                                closed.store(true, std::sync::atomic::Ordering::SeqCst);
                                let _ = evt_tx.send(TelnetEvent::Closed(None));
                                break;
                            }
                        }
                        Some(TelnetCommand::Resize { cols: c, rows: r }) => {
                            cols = c.max(1);
                            rows = r.max(1);
                            // A new size is told to the server only once NAWS
                            // is in effect (RFC 1073 §5).
                            if negotiation.in_effect(OPT_NAWS, true) {
                                let payload = naws_payload(cols, rows);
                                if writer.write_all(&payload).await.is_err()
                                    || writer.flush().await.is_err()
                                {
                                    closed.store(true, std::sync::atomic::Ordering::SeqCst);
                                    let _ = evt_tx.send(TelnetEvent::Closed(None));
                                    break;
                                }
                            }
                        }
                        Some(TelnetCommand::Close) | None => {
                            closed.store(true, std::sync::atomic::Ordering::SeqCst);
                            let _ = writer.shutdown().await;
                            let _ = evt_tx.send(TelnetEvent::Closed(None));
                            break;
                        }
                    }
                }
            }
        }
    });

    (
        TelnetSessionHandle { tx: cmd_tx },
        evt_rx,
    )
}

#[async_trait]
impl RemoteSession for TelnetSession {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::Telnet
    }

    async fn pwd(&self) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("pwd", self.scheme()))
    }

    async fn stat(&self, _remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("stat", self.scheme()))
    }

    async fn list_dir(&self, _remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        Err(ProtoError::UnsupportedCapability("list_dir", self.scheme()))
    }

    async fn mkdir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("mkdir", self.scheme()))
    }

    async fn remove_file(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("remove_file", self.scheme()))
    }

    async fn remove_dir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("remove_dir", self.scheme()))
    }

    async fn rename(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("rename", self.scheme()))
    }

    async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("copy_file", self.scheme()))
    }

    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("symlink", self.scheme()))
    }

    async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("chmod", self.scheme()))
    }

    async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("set_mtime", self.scheme()))
    }

    async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, ProtoError> {
        Err(ProtoError::UnsupportedCapability("checksum", self.scheme()))
    }

    async fn download(
        &self,
        _remote_path: &str,
        _opts: crate::TransferRequest,
        _sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        _progress: Option<&crate::ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("download", self.scheme()))
    }

    async fn upload(
        &self,
        _remote_path: &str,
        _opts: crate::TransferRequest,
        _source: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
        _total_size: Option<u64>,
        _progress: Option<&crate::ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Err(ProtoError::UnsupportedCapability("upload", self.scheme()))
    }

    /// Telnet has no directory to confirm, and `connect` has already proved the
    /// endpoint accepts a connection.
    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        Ok(())
    }

    async fn close(&self) -> Result<(), ProtoError> {
        self.closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // A stream `connect` opened for a terminal that was never attached is
        // shut down here; one already handed to a terminal is closed by it.
        let pending = self.pending_stream.lock().ok().and_then(|mut slot| slot.take());
        if let Some(mut stream) = pending {
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut *stream).await;
        }
        if let Some(jump) = &self.jump {
            let _ = jump.close().await;
        }
        Ok(())
    }

    fn connection_lost(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn telnet_session(&self) -> Option<&TelnetSession> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// A byte stream with one end held by the test.
    fn duplex_pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
        tokio::io::duplex(64 * 1024)
    }

    fn not_closed() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// The opening offer, built from a fresh state table.
    fn opening() -> Vec<u8> {
        let mut negotiation = Negotiation::new();
        initial_negotiation(&mut negotiation)
    }

    /// Reads the opening offer every stream sends first.
    async fn read_opening(reader: &mut (impl tokio::io::AsyncRead + Unpin)) {
        let expected = opening();
        let mut got = vec![0u8; expected.len()];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected, "the opening option offer");
    }

    /// The next terminal output event.
    async fn next_data(events: &mut mpsc::UnboundedReceiver<TelnetEvent>) -> Vec<u8> {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), events.recv())
                .await
                .expect("an event")
            {
                Some(TelnetEvent::Data(bytes)) => return bytes,
                Some(TelnetEvent::Closed(reason)) => panic!("closed instead of data: {reason:?}"),
                None => panic!("the event channel ended"),
            }
        }
    }

    // -- opening negotiation ------------------------------------------------

    #[tokio::test]
    async fn negotiation_opens_with_the_supported_offers() {
        let (server, client) = duplex_pair();
        let (_handle, _events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, not_closed());
        let (mut reader, _writer) = tokio::io::split(server);
        let mut got = vec![0u8; 21];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            vec![
                IAC, WILL, OPT_SGA,
                IAC, WILL, OPT_BINARY,
                IAC, WILL, OPT_NAWS,
                IAC, WILL, OPT_TTYPE,
                IAC, DO, OPT_SGA,
                IAC, DO, OPT_BINARY,
                IAC, DO, OPT_ECHO,
            ]
        );
    }

    #[tokio::test]
    async fn window_size_is_sent_once_naws_is_agreed_and_on_every_resize() {
        let (server, client) = duplex_pair();
        let (handle, _events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, not_closed());
        let (mut reader, mut writer) = tokio::io::split(server);
        read_opening(&mut reader).await;

        // `DO NAWS` answers the `WILL NAWS` already offered, so the size
        // follows at once (RFC 1073 §5).
        writer.write_all(&[IAC, DO, OPT_NAWS]).await.unwrap();
        writer.flush().await.unwrap();
        let mut size = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut size))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(size, [IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]);

        // A resize is reported as it happens, and a 0xFF dimension is doubled.
        handle.resize(255, 24).unwrap();
        let mut wide = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut wide))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wide, [IAC, SB, OPT_NAWS, 0, 255, 255, 0, 24, IAC, SE]);

        handle.close();
    }

    #[tokio::test]
    async fn a_refused_window_size_is_never_sent_and_never_renegotiated() {
        let (server, client) = duplex_pair();
        let (handle, _events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, not_closed());
        let (mut reader, mut writer) = tokio::io::split(server);
        read_opening(&mut reader).await;

        // The server refuses the offered NAWS: the refusal is an answer to our
        // own `WILL NAWS`, so it is not itself answered, and no size is sent.
        writer.write_all(&[IAC, DONT, OPT_NAWS]).await.unwrap();
        writer.flush().await.unwrap();
        handle.resize(120, 40).unwrap();

        // A second `DONT` for an option that is already off changes nothing.
        writer.write_all(&[IAC, DONT, OPT_NAWS]).await.unwrap();
        writer.flush().await.unwrap();

        let mut probe = [0u8; 1];
        let quiet = tokio::time::timeout(Duration::from_millis(150), reader.read(&mut probe)).await;
        assert!(
            quiet.is_err(),
            "a refused NAWS gets neither a size nor another negotiation: {:?}",
            quiet.map(|r| r.map(|n| probe[..n].to_vec()))
        );
        handle.close();
    }

    #[tokio::test]
    async fn terminal_type_is_sent_only_when_the_server_asks_after_agreement() {
        let (server, client) = duplex_pair();
        let (_handle, _events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, not_closed());
        let (mut reader, mut writer) = tokio::io::split(server);
        read_opening(&mut reader).await;

        // A SEND before the option is in effect is not answered (RFC 1091 §5).
        writer
            .write_all(&[IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE])
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let mut probe = [0u8; 1];
        let quiet = tokio::time::timeout(Duration::from_millis(150), reader.read(&mut probe)).await;
        assert!(quiet.is_err(), "no terminal type before DO TERMINAL-TYPE");

        // `DO TERMINAL-TYPE` accepts the offered `WILL TERMINAL-TYPE`
        // silently (it was already sent), and SEND then gets the name.
        writer.write_all(&[IAC, DO, OPT_TTYPE]).await.unwrap();
        writer
            .write_all(&[IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE])
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let expected = terminal_type_is(TERMINAL_TYPE);
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, expected);
        assert_eq!(&expected[3..], b"\x00xterm-256color\xff\xf0");
    }

    // -- state machine ------------------------------------------------------

    #[test]
    fn a_will_we_accept_is_confirmed_once_and_its_refusal_acknowledged_once() {
        let mut negotiation = Negotiation::new();
        let mut parser = TelnetParser::new();

        // ECHO is accepted on the server's side: `DO ECHO` once.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, WILL, OPT_ECHO], true),
            &mut negotiation,
            80,
            24,
        );
        assert_eq!(replies, vec![IAC, DO, OPT_ECHO]);

        // Repeating it changes nothing, so nothing is sent (RFC 854).
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, WILL, OPT_ECHO], true),
            &mut negotiation,
            80,
            24,
        );
        assert!(replies.is_empty(), "a duplicate WILL is not answered");

        // The server withdrawing ECHO while it is on is acknowledged with
        // DONT (RFC 1143 §7) and turns it off.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, WONT, OPT_ECHO], true),
            &mut negotiation,
            80,
            24,
        );
        assert_eq!(replies, vec![IAC, DONT, OPT_ECHO]);
        assert!(!negotiation.in_effect(OPT_ECHO, false));

        // A second WONT for an option that is already off is not answered.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, WONT, OPT_ECHO], true),
            &mut negotiation,
            80,
            24,
        );
        assert!(replies.is_empty());
    }

    #[test]
    fn unsupported_options_are_refused_and_refusals_are_never_answered() {
        let mut negotiation = Negotiation::new();
        let mut parser = TelnetParser::new();

        // LINEMODE (34) is not implemented: a WILL is refused, not ignored.
        let (output, replies) = handle_tokens(
            &parser.feed(&[IAC, WILL, 34], true),
            &mut negotiation,
            80,
            24,
        );
        assert!(output.is_empty(), "no command reaches the terminal as text");
        assert_eq!(replies, vec![IAC, DONT, 34]);

        // A WONT or a DONT for it is a refusal, and refusals change nothing.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, WONT, 34, IAC, DONT, 34], true),
            &mut negotiation,
            80,
            24,
        );
        assert!(replies.is_empty(), "a refusal is never answered");

        // Asking the client to perform an option it does not have is refused
        // with WONT.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DO, 34], true),
            &mut negotiation,
            80,
            24,
        );
        assert_eq!(replies, vec![IAC, WONT, 34]);
    }

    #[test]
    fn the_client_never_echoes_and_never_reports_a_server_side_window_size() {
        let mut negotiation = Negotiation::new();
        let mut parser = TelnetParser::new();

        // `DO ECHO` asks the client to echo the server's output back at it;
        // that could only duplicate every character, so it is refused.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DO, OPT_ECHO], true),
            &mut negotiation,
            80,
            24,
        );
        assert_eq!(replies, vec![IAC, WONT, OPT_ECHO]);

        // A server has no window size and no terminal type: those offers are
        // refused rather than agreed to.
        let (_, replies) = handle_tokens(
            &parser.feed(
                &[IAC, WILL, OPT_NAWS, IAC, WILL, OPT_TTYPE],
                true,
            ),
            &mut negotiation,
            80,
            24,
        );
        assert_eq!(replies, vec![IAC, DONT, OPT_NAWS, IAC, DONT, OPT_TTYPE]);
    }

    #[test]
    fn an_our_side_offer_being_accepted_is_not_answered_twice() {
        let mut negotiation = Negotiation::new();
        let mut parser = TelnetParser::new();
        let mut offer = Vec::new();
        negotiation.request_our_enable(OPT_NAWS, &mut offer);
        negotiation.request_our_enable(OPT_TTYPE, &mut offer);
        negotiation.request_him_enable(OPT_ECHO, &mut offer);
        assert_eq!(
            offer,
            vec![
                IAC, WILL, OPT_NAWS,
                IAC, WILL, OPT_TTYPE,
                IAC, DO, OPT_ECHO,
            ]
        );

        // The server accepts both offers one after the other. Each is already
        // answered by the offer itself, so no further WILL goes out.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DO, OPT_TTYPE], true),
            &mut negotiation,
            80,
            24,
        );
        assert!(replies.is_empty());
        assert!(negotiation.in_effect(OPT_TTYPE, true));

        // The offered NAWS is accepted and the size follows immediately.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DO, OPT_NAWS], true),
            &mut negotiation,
            100,
            30,
        );
        assert_eq!(replies, naws_payload(100, 30));
        assert!(negotiation.in_effect(OPT_NAWS, true));

        // A repeated DO for an option that is already on is ignored.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DO, OPT_NAWS], true),
            &mut negotiation,
            100,
            30,
        );
        assert!(replies.is_empty());

        // When NAWS is switched back off, the DONT is acknowledged with WONT
        // and the option really is off afterwards.
        let (_, replies) = handle_tokens(
            &parser.feed(&[IAC, DONT, OPT_NAWS], true),
            &mut negotiation,
            100,
            30,
        );
        assert_eq!(replies, vec![IAC, WONT, OPT_NAWS]);
        assert!(!negotiation.in_effect(OPT_NAWS, true));
    }

    #[test]
    fn the_request_tables_never_offer_an_option_the_client_does_not_implement() {
        let mut negotiation = Negotiation::new();
        let mut out = Vec::new();
        negotiation.request_our_enable(OPT_ECHO, &mut out);
        negotiation.request_him_enable(OPT_NAWS, &mut out);
        negotiation.request_him_enable(OPT_TTYPE, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn a_synch_and_the_other_two_byte_commands_never_become_text() {
        let mut negotiation = Negotiation::new();
        let mut parser = TelnetParser::new();
        // NOP, DM, BRK, IP, AO, EC, EL, GA and AYT around some output.
        let (output, replies) = handle_tokens(
            &parser.feed(
                &[
                    b'a', IAC, NOP, b'b', IAC, DM, b'c', IAC, BRK, IAC, IP, IAC, AO, IAC, EC,
                    IAC, EL, IAC, GA, IAC, AYT, b'd', IAC, 0xF1, b'e',
                ],
                true,
            ),
            &mut negotiation,
            80,
            24,
        );
        // AYT is the one command RFC 854 obliges the receiver to answer with
        // something visible, and the evidence is shown on this terminal only:
        // nothing goes back to the server.
        let mut expected = b"abc".to_vec();
        expected.extend_from_slice(AYT_ANSWER);
        expected.extend_from_slice(b"de");
        assert_eq!(output, expected);
        assert!(replies.is_empty(), "an AYT answer is not server input");
    }

    // -- parsing ------------------------------------------------------------

    #[test]
    fn a_split_option_command_is_held_until_its_option_arrives() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[b'a', IAC, DO], true),
            vec![TelnetToken::Data(b"a".to_vec())]
        );
        assert_eq!(
            parser.feed(&[OPT_NAWS, b'b'], true),
            vec![
                TelnetToken::Command {
                    command: DO,
                    option: Some(OPT_NAWS)
                },
                TelnetToken::Data(b"b".to_vec()),
            ]
        );
    }

    #[test]
    fn a_split_subnegotiation_is_never_shown_as_text() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[b'o', b'k', IAC, SB, OPT_TTYPE], true),
            vec![TelnetToken::Data(b"ok".to_vec())]
        );
        assert_eq!(
            parser.feed(&[TTYPE_SEND, IAC, SE, b'!'], true),
            vec![
                TelnetToken::Subnegotiation {
                    option: OPT_TTYPE,
                    payload: vec![TTYPE_SEND],
                },
                TelnetToken::Data(b"!".to_vec()),
            ]
        );
    }

    #[test]
    fn a_doubled_iac_is_one_literal_byte_of_output() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[b'a', IAC, IAC, b'b'], true),
            vec![TelnetToken::Data(vec![b'a', 0xFF, b'b'])]
        );
    }

    #[test]
    fn a_doubled_iac_inside_a_subnegotiation_is_one_literal_byte() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[IAC, SB, OPT_TTYPE, IAC, IAC, IAC, SE], true),
            vec![TelnetToken::Subnegotiation {
                option: OPT_TTYPE,
                payload: vec![IAC],
            }]
        );
    }

    #[test]
    fn the_nul_padding_a_bare_carriage_return_is_stripped() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[b'a', b'\r', 0, b'b'], true),
            vec![TelnetToken::Data(vec![b'a', b'\r', b'b'])]
        );
        // Split between the CR and its NUL: the padding is still recognised.
        assert_eq!(
            parser.feed(&[b'\r'], true),
            vec![TelnetToken::Data(vec![b'\r'])]
        );
        assert_eq!(
            parser.feed(&[0, b'x'], true),
            vec![TelnetToken::Data(b"x".to_vec())]
        );
        // `CR LF` is a new line and both bytes belong to the terminal.
        assert_eq!(
            parser.feed(b"one\r\ntwo", true),
            vec![TelnetToken::Data(b"one\r\ntwo".to_vec())]
        );
    }

    #[test]
    fn a_cr_nul_pair_is_data_once_the_server_transmits_binary() {
        let mut parser = TelnetParser::new();
        assert_eq!(
            parser.feed(&[b'\r', 0], false),
            vec![TelnetToken::Data(vec![b'\r', 0])]
        );
    }

    // -- encoding -----------------------------------------------------------

    /// Encodes one burst of input the way the stream does: `encode`, then the
    /// line flush a single `Write` command ends with.
    fn encode_with(encoder: &mut NvtEncoder, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encoder.encode(bytes, &mut out);
        encoder.flush_line(&mut out);
        out
    }

    fn encode(bytes: &[u8]) -> Vec<u8> {
        encode_with(&mut NvtEncoder::new(), bytes)
    }

    #[test]
    fn typed_bytes_are_escaped_and_carriage_returns_are_never_left_bare() {
        assert_eq!(encode(b"ls"), b"ls");
        // Enter is one CR and stands alone: `CR NUL` is a bare carriage
        // return (RFC 854).
        assert_eq!(encode(b"ls\r"), b"ls\r\0");
        // A CR already followed by LF is the new line it always was.
        assert_eq!(encode(b"ls\r\n"), b"ls\r\n");
        // A lone LF is a new line too, which NVT spells `CR LF`.
        assert_eq!(encode(b"one\ntwo"), b"one\r\ntwo");
        // IAC is doubled: it is the one reserved byte.
        assert_eq!(encode(&[0xFF]), vec![0xFF, 0xFF]);
        assert_eq!(encode(b"a\xffb"), vec![b'a', 0xFF, 0xFF, b'b']);
    }

    #[test]
    fn a_carriage_return_split_across_two_key_presses_is_still_one_new_line() {
        // The CR is held until the next byte says whether a line feed follows.
        let mut encoder = NvtEncoder::new();
        let mut out = Vec::new();
        encoder.encode(b"one\r", &mut out);
        assert_eq!(out, b"one", "a trailing CR is held back");
        encoder.encode(b"\ntwo", &mut out);
        assert_eq!(out, b"one\r\ntwo");

        // A CR followed by something else is padded, and what follows is not
        // swallowed.
        let mut encoder = NvtEncoder::new();
        let mut out = Vec::new();
        encoder.encode(b"a\r", &mut out);
        encoder.encode(b"b", &mut out);
        encoder.flush_line(&mut out);
        assert_eq!(out, b"a\r\0b");

        // A CR held at the end of the burst is a lone carriage return.
        let mut encoder = NvtEncoder::new();
        assert_eq!(encode_with(&mut encoder, b"x\r"), b"x\r\0");
    }

    #[test]
    fn transmit_binary_passes_carriage_returns_through_and_still_escapes_iac() {
        let mut encoder = NvtEncoder::new();
        encoder.set_transmit_binary(true).unwrap();
        assert_eq!(encode_with(&mut encoder, b"ls\r"), b"ls\r");
        assert_eq!(encode_with(&mut encoder, b"one\ntwo"), b"one\ntwo");
        assert_eq!(encode_with(&mut encoder, &[0xFF]), vec![0xFF, 0xFF]);
        assert_eq!(encode_with(&mut encoder, b"\r\0"), b"\r\0");
        // A held CR stops the mode switch: bytes already formed cannot be
        // reinterpreted.
        let mut canonical = NvtEncoder::new();
        let mut out = Vec::new();
        canonical.encode(b"a\r", &mut out);
        assert!(canonical.set_transmit_binary(true).is_err());
        canonical.flush_line(&mut out);
        assert_eq!(out, b"a\r\0");
        assert!(canonical.set_transmit_binary(true).is_ok());
    }

    #[test]
    fn a_login_line_is_escaped_ended_with_crlf_and_cannot_inject_another_line() {
        assert_eq!(encode_login_line(b"alice"), b"alice\r\n");
        assert_eq!(encode_login_line(b"\xffx"), vec![0xFF, 0xFF, b'x', b'\r', b'\n']);
        assert_eq!(encode_login_line(b"alice\r\nquit"), b"alicequit\r\n");
        assert_eq!(encode_login_line(b""), b"\r\n");
    }

    // -- live streams -------------------------------------------------------

    #[tokio::test]
    async fn forwards_plain_bytes_in_both_directions() {
        let (server, client) = duplex_pair();
        let closed = not_closed();
        let (handle, mut events) = start_telnet_stream(
            Box::new(client),
            None,
            None,
            80,
            24,
            Arc::clone(&closed),
        );
        let (mut server_reader, mut server_writer) = tokio::io::split(server);
        read_opening(&mut server_reader).await;

        server_writer.write_all(b"login: ").await.unwrap();
        server_writer.flush().await.unwrap();
        assert_eq!(next_data(&mut events).await, b"login: ");

        // Typed input arrives with CR LF intact: it was already a new line.
        handle.write_bytes(b"alice\r\n".to_vec()).unwrap();
        let mut line = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), server_reader.read_exact(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&line, b"alice\r\n");

        handle.close();
        let ended = events.recv().await;
        assert!(matches!(ended, Some(TelnetEvent::Closed(None))));
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
        let _ = server_writer.shutdown().await;
    }

    #[tokio::test]
    async fn a_lone_enter_is_padded_and_an_iac_typed_by_hand_is_escaped() {
        let (server, client) = duplex_pair();
        let (handle, _events) =
            start_telnet_stream(Box::new(client), None, None, 80, 24, not_closed());
        let (mut server_reader, mut server_writer) = tokio::io::split(server);
        read_opening(&mut server_reader).await;

        handle.write_bytes(vec![b'\r']).unwrap();
        let mut enter = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), server_reader.read_exact(&mut enter))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&enter, b"\r\0");

        handle.write_bytes(vec![0xFF, b'q']).unwrap();
        let mut escaped = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), server_reader.read_exact(&mut escaped))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&escaped, &[0xFF, 0xFF, b'q']);

        handle.close();
        let _ = server_writer.shutdown().await;
    }

    #[tokio::test]
    async fn a_login_name_and_password_are_sent_when_configured() {
        let (server, client) = duplex_pair();
        let (_handle, _events) = start_telnet_stream(
            Box::new(client),
            Some("alice".to_string()),
            Some("secret".to_string()),
            80,
            24,
            not_closed(),
        );
        let (mut reader, _writer) = tokio::io::split(server);
        read_opening(&mut reader).await;
        let mut got = vec![0u8; 15];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"alice\r\nsecret\r\n");
    }

    #[tokio::test]
    async fn the_server_closing_the_stream_is_reported_once_as_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        });
        let cfg = TelnetConnectConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            proxy: None,
            timeout: Duration::from_secs(5),
        };
        let session = TelnetSession::connect(cfg, None).await.unwrap();
        let (_handle, mut events) = session.open_stream(80, 24).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ended, TelnetEvent::Closed(_)));
        assert!(session.connection_lost());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn file_operations_are_refused_with_the_scheme_named() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(socket);
        });
        let cfg = TelnetConnectConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            proxy: None,
            timeout: Duration::from_secs(5),
        };
        let session = TelnetSession::connect(cfg, None).await.unwrap();
        assert_eq!(session.scheme(), ProtocolScheme::Telnet);
        for error in [
            session.pwd().await.unwrap_err(),
            session.list_dir("/").await.unwrap_err(),
            session.mkdir("/x").await.unwrap_err(),
            session.rename("a", "b").await.unwrap_err(),
            session.exec_command("ls").await.unwrap_err(),
        ] {
            assert!(matches!(
                error,
                ProtoError::UnsupportedCapability(_, ProtocolScheme::Telnet)
            ));
        }
        server.abort();
    }
}

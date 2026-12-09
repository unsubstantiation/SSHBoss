//! Minimal pure-Rust D-Bus wire-protocol client and AT-SPI2 accessibility client.
//!
//! Replaces the `python3-pyatspi` dependency used by the Linux X11 desktop vault
//! lifecycle and native GTK file-chooser smoke harness, with zero external crates
//! beyond the Rust standard library.

use std::fmt;

/// AT-SPI2 `AtspiStateType` bit positions in `org.a11y.atspi.Accessible.GetState() -> au`.
pub const STATE_FOCUSED: u32 = 12;
pub const STATE_SENSITIVE: u32 = 24;
pub const STATE_SHOWING: u32 = 25;

pub const ATSPI_BUS_REGISTRY: &str = "org.a11y.atspi.Registry";
pub const ATSPI_PATH_ROOT: &str = "/org/a11y/atspi/accessible/root";
pub const ATSPI_PATH_NULL: &str = "/org/a11y/atspi/null";

pub const IFACE_DBUS: &str = "org.freedesktop.DBus";
pub const IFACE_PROPERTIES: &str = "org.freedesktop.DBus.Properties";
pub const IFACE_A11Y_BUS: &str = "org.a11y.Bus";
pub const IFACE_ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
pub const IFACE_ACTION: &str = "org.a11y.atspi.Action";
pub const IFACE_COMPONENT: &str = "org.a11y.atspi.Component";
pub const IFACE_TEXT: &str = "org.a11y.atspi.Text";
pub const IFACE_EDITABLE_TEXT: &str = "org.a11y.atspi.EditableText";

pub const MSG_METHOD_CALL: u8 = 1;
pub const MSG_METHOD_RETURN: u8 = 2;
pub const MSG_ERROR: u8 = 3;
pub const MSG_SIGNAL: u8 = 4;

const HDR_PATH: u8 = 1;
const HDR_INTERFACE: u8 = 2;
const HDR_MEMBER: u8 = 3;
const HDR_ERROR_NAME: u8 = 4;
const HDR_REPLY_SERIAL: u8 = 5;
const HDR_DESTINATION: u8 = 6;
const HDR_SENDER: u8 = 7;
const HDR_SIGNATURE: u8 = 8;

const ROLE_EXTENDED: u32 = 70;

/// Reference to a remote AT-SPI2 accessible object `(bus_name, object_path)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtspiRef {
    pub bus_name: String,
    pub path: String,
}

impl AtspiRef {
    pub fn desktop_root() -> Self {
        Self {
            bus_name: ATSPI_BUS_REGISTRY.to_string(),
            path: ATSPI_PATH_ROOT.to_string(),
        }
    }

    pub fn is_null(&self) -> bool {
        self.bus_name.is_empty() || self.path.is_empty() || self.path == ATSPI_PATH_NULL
    }
}

/// Check whether an `AtspiStateSet` (`GetState() -> au`) contains `state`.
pub fn state_set_contains(words: &[u32], state: u32) -> bool {
    let idx = (state / 32) as usize;
    let mask = 1u32 << (state % 32);
    words.get(idx).is_some_and(|w| (w & mask) != 0)
}

/// Map standard `AtspiRole` numeric values (`GetRole() -> u`) to `pyatspi` role names.
///
/// Matches `GNOME/at-spi2-core` `AtspiRole` (`0..=130`), preserving `"push button"` for
/// role `43` across both `at-spi2-core` 2.52 (`ATSPI_ROLE_PUSH_BUTTON`) and `>= 2.54`
/// (`ATSPI_ROLE_BUTTON`), and returning `None` for `ATSPI_ROLE_EXTENDED` (`70`) or
/// unknown future roles so callers fall back to `GetRoleName()`.
pub fn role_name_from_id(role: u32) -> Option<&'static str> {
    if role == ROLE_EXTENDED {
        return None;
    }
    const ROLE_NAMES: &[&str] = &[
        "invalid",              // 0
        "accelerator label",    // 1
        "alert",                // 2
        "animation",            // 3
        "arrow",                // 4
        "calendar",             // 5
        "canvas",               // 6
        "check box",            // 7
        "check menu item",      // 8
        "color chooser",        // 9
        "column header",        // 10
        "combo box",            // 11
        "date editor",          // 12
        "desktop icon",         // 13
        "desktop frame",        // 14
        "dial",                 // 15
        "dialog",               // 16
        "directory pane",       // 17
        "drawing area",         // 18
        "file chooser",         // 19
        "filler",               // 20
        "focus traversable",    // 21
        "font chooser",         // 22
        "frame",                // 23
        "glass pane",           // 24
        "html container",       // 25
        "icon",                 // 26
        "image",                // 27
        "internal frame",       // 28
        "label",                // 29
        "layered pane",         // 30
        "list",                 // 31
        "list item",            // 32
        "menu",                 // 33
        "menu bar",             // 34
        "menu item",            // 35
        "option pane",          // 36
        "page tab",             // 37
        "page tab list",        // 38
        "panel",                // 39
        "password text",        // 40
        "popup menu",           // 41
        "progress bar",         // 42
        "push button",          // 43
        "radio button",         // 44
        "radio menu item",      // 45
        "root pane",            // 46
        "row header",           // 47
        "scroll bar",           // 48
        "scroll pane",          // 49
        "separator",            // 50
        "slider",               // 51
        "spin button",          // 52
        "split pane",           // 53
        "status bar",           // 54
        "table",                // 55
        "table cell",           // 56
        "table column header",  // 57
        "table row header",     // 58
        "tearoff menu item",    // 59
        "terminal",             // 60
        "text",                 // 61
        "toggle button",        // 62
        "tool bar",             // 63
        "tool tip",             // 64
        "tree",                 // 65
        "tree table",           // 66
        "unknown",              // 67
        "viewport",             // 68
        "window",               // 69
        "extended",             // 70 (handled above)
        "header",               // 71
        "footer",               // 72
        "paragraph",            // 73
        "ruler",                // 74
        "application",          // 75
        "autocomplete",         // 76
        "editbar",              // 77
        "embedded",             // 78
        "entry",                // 79
        "chart",                // 80
        "caption",              // 81
        "document frame",       // 82
        "heading",              // 83
        "page",                 // 84
        "section",              // 85
        "redundant object",     // 86
        "form",                 // 87
        "link",                 // 88
        "input method window",  // 89
        "table row",            // 90
        "tree item",            // 91
        "document spreadsheet", // 92
        "document presentation",// 93
        "document text",        // 94
        "document web",         // 95
        "document email",       // 96
        "comment",              // 97
        "list box",             // 98
        "grouping",             // 99
        "image map",            // 100
        "notification",         // 101
        "info bar",             // 102
        "level bar",            // 103
        "title bar",            // 104
        "block quote",          // 105
        "audio",                // 106
        "video",                // 107
        "definition",           // 108
        "article",              // 109
        "landmark",             // 110
        "log",                  // 111
        "marquee",              // 112
        "math",                 // 113
        "rating",               // 114
        "timer",                // 115
        "static",               // 116
        "math fraction",        // 117
        "math root",            // 118
        "subscript",            // 119
        "superscript",          // 120
        "description list",     // 121
        "description term",     // 122
        "description value",    // 123
        "footnote",             // 124
        "content deletion",     // 125
        "content insertion",    // 126
        "mark",                 // 127
        "suggestion",           // 128
        "push button menu",     // 129
        "switch",               // 130
    ];
    ROLE_NAMES.get(role as usize).copied()
}

/// Parsed Unix-domain transport from a D-Bus server address string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusUnixAddr {
    Path(std::path::PathBuf),
    Abstract(Vec<u8>),
}

fn percent_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("truncated percent-escape in D-Bus address: {input}"));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid percent-escape in D-Bus address: {input}"))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid percent-escape in D-Bus address: {input}"))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Parse the first `unix:` entry in a `;`-separated D-Bus address string.
pub fn parse_dbus_unix_address(address: &str) -> Result<DbusUnixAddr, String> {
    for entry in address.split(';') {
        let entry = entry.trim();
        let Some(rest) = entry.strip_prefix("unix:") else {
            continue;
        };
        let mut path_val: Option<Vec<u8>> = None;
        let mut abstract_val: Option<Vec<u8>> = None;
        for kv in rest.split(',') {
            if kv.is_empty() {
                continue;
            }
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k {
                "path" => path_val = Some(percent_decode(v)?),
                "abstract" => abstract_val = Some(percent_decode(v)?),
                _ => {}
            }
        }
        if let Some(p) = path_val {
            let s = String::from_utf8(p)
                .map_err(|e| format!("non-UTF-8 unix:path in D-Bus address: {e}"))?;
            return Ok(DbusUnixAddr::Path(std::path::PathBuf::from(s)));
        }
        if let Some(a) = abstract_val {
            return Ok(DbusUnixAddr::Abstract(a));
        }
    }
    Err(format!("no supported unix: transport in D-Bus address: {address:?}"))
}

/// Encode a decimal UID string as lowercase ASCII hex for SASL `AUTH EXTERNAL`.
pub fn sasl_external_hex(uid_decimal: &str) -> String {
    let mut out = String::with_capacity(uid_decimal.len() * 2);
    for &b in uid_decimal.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusError {
    Io(String),
    Protocol(String),
    Remote { name: String, message: String },
}

impl fmt::Display for DbusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(s) => write!(f, "D-Bus I/O error: {s}"),
            Self::Protocol(s) => write!(f, "D-Bus protocol error: {s}"),
            Self::Remote { name, message } => {
                if message.is_empty() {
                    write!(f, "D-Bus remote error {name}")
                } else {
                    write!(f, "D-Bus remote error {name}: {message}")
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbusMessage {
    pub msg_type: u8,
    pub flags: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub signature: String,
    pub endian: u8,
    pub body: Vec<u8>,
}

/// Little-endian D-Bus wire body writer (aligned relative to offset 0 mod 8).
#[derive(Default)]
pub struct DbusWriter {
    buf: Vec<u8>,
}

impl DbusWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn align(&mut self, alignment: usize) {
        debug_assert!(alignment.is_power_of_two());
        while self.buf.len() % alignment != 0 {
            self.buf.push(0);
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    pub fn write_i32(&mut self, v: i32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_str(&mut self, s: &str) {
        self.align(4);
        let bytes = s.as_bytes();
        self.buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
    }

    pub fn write_signature(&mut self, sig: &str) {
        let bytes = sig.as_bytes();
        assert!(bytes.len() <= 255, "D-Bus signature exceeds 255 bytes");
        self.buf.push(bytes.len() as u8);
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
    }

    pub fn write_array(
        &mut self,
        elem_align: usize,
        f: impl FnOnce(&mut DbusWriter),
    ) {
        self.align(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.align(elem_align);
        let start = self.buf.len();
        f(self);
        let byte_len = (self.buf.len() - start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
    }
}

/// D-Bus wire body reader supporting both little-endian (`'l'`) and big-endian (`'B'`).
pub struct DbusReader<'a> {
    buf: &'a [u8],
    pos: usize,
    endian: u8,
}

impl<'a> DbusReader<'a> {
    pub fn new(buf: &'a [u8], endian: u8) -> Self {
        Self { buf, pos: 0, endian }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn align(&mut self, alignment: usize) -> Result<(), DbusError> {
        debug_assert!(alignment.is_power_of_two());
        let rem = self.pos % alignment;
        if rem != 0 {
            self.pos += alignment - rem;
        }
        if self.pos > self.buf.len() {
            return Err(DbusError::Protocol("unexpected EOF during alignment".into()));
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DbusError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| DbusError::Protocol("buffer offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(DbusError::Protocol(format!(
                "unexpected EOF reading {n} bytes at {} (len {})",
                self.pos,
                self.buf.len()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, DbusError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, DbusError> {
        self.align(2)?;
        let b: [u8; 2] = self.take(2)?.try_into().unwrap();
        Ok(if self.endian == b'B' {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    }

    pub fn read_u32(&mut self) -> Result<u32, DbusError> {
        self.align(4)?;
        let b: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(if self.endian == b'B' {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    pub fn read_i32(&mut self) -> Result<i32, DbusError> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_u64(&mut self) -> Result<u64, DbusError> {
        self.align(8)?;
        let b: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(if self.endian == b'B' {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }

    pub fn read_bool(&mut self) -> Result<bool, DbusError> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DbusError::Protocol(format!("invalid D-Bus boolean: {other}"))),
        }
    }

    pub fn read_str(&mut self) -> Result<String, DbusError> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(DbusError::Protocol("missing NUL terminator on string".into()));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|e| DbusError::Protocol(format!("invalid UTF-8 string: {e}")))
    }

    pub fn read_signature(&mut self) -> Result<String, DbusError> {
        let len = self.read_u8()? as usize;
        let bytes = self.take(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(DbusError::Protocol(
                "missing NUL terminator on signature".into(),
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|e| DbusError::Protocol(format!("invalid UTF-8 signature: {e}")))
    }

    pub fn read_array<T>(
        &mut self,
        elem_align: usize,
        mut read_elem: impl FnMut(&mut DbusReader<'a>) -> Result<T, DbusError>,
    ) -> Result<Vec<T>, DbusError> {
        let byte_len = self.read_u32()? as usize;
        self.align(elem_align)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| DbusError::Protocol("array length overflow".into()))?;
        if end > self.buf.len() {
            return Err(DbusError::Protocol(format!(
                "array extends past message end ({end} > {})",
                self.buf.len()
            )));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(read_elem(self)?);
        }
        if self.pos != end {
            return Err(DbusError::Protocol(format!(
                "array element overrun ({} != {end})",
                self.pos
            )));
        }
        Ok(out)
    }

    /// Skip a single complete D-Bus type described by `sig` (used for unknown header fields).
    pub fn skip_value(&mut self, sig: &str) -> Result<(), DbusError> {
        let (consumed, ()) = self.skip_one_type(sig.as_bytes())?;
        if consumed != sig.len() {
            return Err(DbusError::Protocol(format!(
                "trailing signature bytes in {sig:?}"
            )));
        }
        Ok(())
    }

    fn type_alignment(sig: &[u8]) -> Result<usize, DbusError> {
        match sig.first().copied() {
            Some(b'y' | b'g' | b'v') => Ok(1),
            Some(b'n' | b'q') => Ok(2),
            Some(b'b' | b'i' | b'u' | b's' | b'o' | b'a' | b'h') => Ok(4),
            Some(b'x' | b't' | b'd' | b'(' | b'{') => Ok(8),
            other => Err(DbusError::Protocol(format!(
                "unsupported D-Bus signature byte: {other:?}"
            ))),
        }
    }

    fn single_type_len(sig: &[u8]) -> Result<usize, DbusError> {
        match sig.first().copied() {
            Some(b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b's' | b'o'
            | b'g' | b'v' | b'h') => Ok(1),
            Some(b'a') => {
                if sig.len() < 2 {
                    return Err(DbusError::Protocol("truncated array signature".into()));
                }
                Ok(1 + Self::single_type_len(&sig[1..])?)
            }
            Some(open @ (b'(' | b'{')) => {
                let close = if open == b'(' { b')' } else { b'}' };
                let mut idx = 1;
                while idx < sig.len() && sig[idx] != close {
                    idx += Self::single_type_len(&sig[idx..])?;
                }
                if idx >= sig.len() || sig[idx] != close {
                    return Err(DbusError::Protocol("unclosed container signature".into()));
                }
                Ok(idx + 1)
            }
            other => Err(DbusError::Protocol(format!(
                "invalid D-Bus signature byte: {other:?}"
            ))),
        }
    }

    fn skip_one_type(&mut self, sig: &[u8]) -> Result<(usize, ()), DbusError> {
        let len = Self::single_type_len(sig)?;
        match sig[0] {
            b'y' => {
                self.read_u8()?;
            }
            b'n' | b'q' => {
                self.read_u16()?;
            }
            b'b' | b'i' | b'u' | b'h' => {
                self.read_u32()?;
            }
            b'x' | b't' | b'd' => {
                self.read_u64()?;
            }
            b's' | b'o' => {
                self.read_str()?;
            }
            b'g' => {
                self.read_signature()?;
            }
            b'v' => {
                let inner = self.read_signature()?;
                self.skip_value(&inner)?;
            }
            b'a' => {
                let elem_sig = &sig[1..len];
                let elem_align = Self::type_alignment(elem_sig)?;
                let byte_len = self.read_u32()? as usize;
                self.align(elem_align)?;
                self.take(byte_len)?;
            }
            b'(' | b'{' => {
                self.align(8)?;
                let mut idx = 1;
                while idx < len - 1 {
                    let (step, ()) = self.skip_one_type(&sig[idx..len - 1])?;
                    idx += step;
                }
            }
            _ => unreachable!(),
        }
        Ok((len, ()))
    }
}

fn write_header_str_field(w: &mut DbusWriter, code: u8, sig_char: u8, val: &str) {
    w.align(8);
    w.write_u8(code);
    w.write_u8(1);
    w.write_u8(sig_char);
    w.write_u8(0);
    w.write_str(val);
}

fn write_header_u32_field(w: &mut DbusWriter, code: u8, val: u32) {
    w.align(8);
    w.write_u8(code);
    w.write_u8(1);
    w.write_u8(b'u');
    w.write_u8(0);
    w.write_u32(val);
}

fn write_header_sig_field(w: &mut DbusWriter, code: u8, sig: &str) {
    w.align(8);
    w.write_u8(code);
    w.write_u8(1);
    w.write_u8(b'g');
    w.write_u8(0);
    w.write_signature(sig);
}

/// Marshal a complete D-Bus message (`METHOD_CALL`, `METHOD_RETURN`, `ERROR`, or `SIGNAL`).
pub fn marshal_message(msg: &DbusMessage) -> Vec<u8> {
    let mut w = DbusWriter::new();
    w.write_u8(b'l');
    w.write_u8(msg.msg_type);
    w.write_u8(msg.flags);
    w.write_u8(1); // major protocol version
    w.write_u32(msg.body.len() as u32);
    w.write_u32(msg.serial);

    w.write_array(8, |hw| {
        if let Some(ref p) = msg.path {
            write_header_str_field(hw, HDR_PATH, b'o', p);
        }
        if let Some(ref iface) = msg.interface {
            write_header_str_field(hw, HDR_INTERFACE, b's', iface);
        }
        if let Some(ref m) = msg.member {
            write_header_str_field(hw, HDR_MEMBER, b's', m);
        }
        if let Some(ref err) = msg.error_name {
            write_header_str_field(hw, HDR_ERROR_NAME, b's', err);
        }
        if let Some(rs) = msg.reply_serial {
            write_header_u32_field(hw, HDR_REPLY_SERIAL, rs);
        }
        if let Some(ref dest) = msg.destination {
            write_header_str_field(hw, HDR_DESTINATION, b's', dest);
        }
        if let Some(ref sender) = msg.sender {
            write_header_str_field(hw, HDR_SENDER, b's', sender);
        }
        if !msg.signature.is_empty() {
            write_header_sig_field(hw, HDR_SIGNATURE, &msg.signature);
        }
    });
    w.align(8);
    let mut bytes = w.into_bytes();
    bytes.extend_from_slice(&msg.body);
    bytes
}

/// Read a single framed D-Bus message from any `std::io::Read` stream.
pub fn read_message(stream: &mut impl std::io::Read) -> Result<DbusMessage, DbusError> {
    let mut fixed = [0u8; 16];
    stream
        .read_exact(&mut fixed)
        .map_err(|e| DbusError::Io(e.to_string()))?;
    let endian = fixed[0];
    if endian != b'l' && endian != b'B' {
        return Err(DbusError::Protocol(format!(
            "invalid endian byte: 0x{endian:02x}"
        )));
    }
    let msg_type = fixed[1];
    let flags = fixed[2];
    let version = fixed[3];
    if version != 1 {
        return Err(DbusError::Protocol(format!(
            "unsupported D-Bus protocol version: {version}"
        )));
    }
    let u32_from = |b: [u8; 4]| {
        if endian == b'B' {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let body_len = u32_from(fixed[4..8].try_into().unwrap()) as usize;
    let serial = u32_from(fixed[8..12].try_into().unwrap());
    let fields_len = u32_from(fixed[12..16].try_into().unwrap()) as usize;
    if fields_len > (1 << 24) || body_len > (1 << 26) {
        return Err(DbusError::Protocol("D-Bus frame exceeds safety cap".into()));
    }
    let padded_fields_len = (fields_len + 7) & !7;
    let mut rest = vec![0u8; 16 + padded_fields_len];
    rest[..16].copy_from_slice(&fixed);
    stream
        .read_exact(&mut rest[16..])
        .map_err(|e| DbusError::Io(e.to_string()))?;

    let mut body = vec![0u8; body_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| DbusError::Io(e.to_string()))?;

    let mut r = DbusReader::new(&rest[..16 + fields_len], endian);
    // Advance past fixed 12 bytes so `read_array` reads the fields_len at offset 12.
    let _ = r.read_u32()?;
    let _ = r.read_u32()?;
    let _ = r.read_u32()?;

    let mut path = None;
    let mut interface = None;
    let mut member = None;
    let mut error_name = None;
    let mut reply_serial = None;
    let mut destination = None;
    let mut sender = None;
    let mut signature = String::new();

    r.read_array(8, |fr| {
        fr.align(8)?;
        let code = fr.read_u8()?;
        let sig = fr.read_signature()?;
        match (code, sig.as_str()) {
            (HDR_PATH, "o") => path = Some(fr.read_str()?),
            (HDR_INTERFACE, "s") => interface = Some(fr.read_str()?),
            (HDR_MEMBER, "s") => member = Some(fr.read_str()?),
            (HDR_ERROR_NAME, "s") => error_name = Some(fr.read_str()?),
            (HDR_REPLY_SERIAL, "u") => reply_serial = Some(fr.read_u32()?),
            (HDR_DESTINATION, "s") => destination = Some(fr.read_str()?),
            (HDR_SENDER, "s") => sender = Some(fr.read_str()?),
            (HDR_SIGNATURE, "g") => signature = fr.read_signature()?,
            _ => fr.skip_value(&sig)?,
        }
        Ok(())
    })?;

    Ok(DbusMessage {
        msg_type,
        flags,
        serial,
        path,
        interface,
        member,
        error_name,
        reply_serial,
        destination,
        sender,
        signature,
        endian,
        body,
    })
}

/// Perform the client side of the D-Bus SASL `EXTERNAL` authentication handshake.
pub fn sasl_authenticate_external(
    reader: &mut impl std::io::Read,
    writer: &mut impl std::io::Write,
    uid_decimal: &str,
) -> Result<(), DbusError> {
    let hex_uid = sasl_external_hex(uid_decimal);
    let auth_cmd = format!("\0AUTH EXTERNAL {hex_uid}\r\n");
    writer
        .write_all(auth_cmd.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| DbusError::Io(e.to_string()))?;

    let line = read_crlf_line(reader)?;
    if !line.starts_with("OK ") && line != "OK" {
        return Err(DbusError::Protocol(format!(
            "D-Bus SASL AUTH EXTERNAL rejected: {line:?}"
        )));
    }
    writer
        .write_all(b"BEGIN\r\n")
        .and_then(|()| writer.flush())
        .map_err(|e| DbusError::Io(e.to_string()))?;
    Ok(())
}

fn read_crlf_line(reader: &mut impl std::io::Read) -> Result<String, DbusError> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        reader
            .read_exact(&mut byte)
            .map_err(|e| DbusError::Io(e.to_string()))?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf)
                .map_err(|e| DbusError::Protocol(format!("non-UTF-8 SASL line: {e}")));
        }
        if buf.len() > 4096 {
            return Err(DbusError::Protocol("SASL line exceeds 4096 bytes".into()));
        }
    }
}

fn connect_dbus_streams(
    addr: &DbusUnixAddr,
) -> Result<(Box<dyn std::io::Read + Send>, Box<dyn std::io::Write + Send>), DbusError> {
    let timeout = std::time::Duration::from_secs(10);
    match addr {
        DbusUnixAddr::Path(p) => sshboss_platform::gui_os::connect_unix_path_stream(p, timeout)
            .map_err(DbusError::Io),
        DbusUnixAddr::Abstract(name) => {
            sshboss_platform::gui_os::connect_unix_abstract_stream(name, timeout)
                .map_err(DbusError::Io)
        }
    }
}

pub struct DbusConnection {
    reader: Box<dyn std::io::Read + Send>,
    writer: Box<dyn std::io::Write + Send>,
    next_serial: u32,
    pub unique_name: String,
}

impl DbusConnection {
    pub fn connect(address: &str) -> Result<Self, DbusError> {
        let parsed = parse_dbus_unix_address(address).map_err(DbusError::Protocol)?;
        let (reader, writer) = connect_dbus_streams(&parsed)?;
        let uid = sshboss_platform::gui_os::current_process_uid_decimal();
        Self::from_streams(reader, writer, &uid)
    }

    pub fn from_streams(
        mut reader: Box<dyn std::io::Read + Send>,
        mut writer: Box<dyn std::io::Write + Send>,
        uid_decimal: &str,
    ) -> Result<Self, DbusError> {
        sasl_authenticate_external(&mut reader, &mut writer, uid_decimal)?;

        let mut conn = Self {
            reader,
            writer,
            next_serial: 1,
            unique_name: String::new(),
        };
        let reply = conn.call(
            IFACE_DBUS,
            "/org/freedesktop/DBus",
            IFACE_DBUS,
            "Hello",
            "",
            Vec::new(),
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        conn.unique_name = r.read_str()?;
        Ok(conn)
    }

    pub fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: Vec<u8>,
    ) -> Result<DbusMessage, DbusError> {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        let msg = DbusMessage {
            msg_type: MSG_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(destination.to_string()),
            sender: None,
            signature: signature.to_string(),
            endian: b'l',
            body,
        };
        let wire = marshal_message(&msg);
        self.writer
            .write_all(&wire)
            .and_then(|()| self.writer.flush())
            .map_err(|e| DbusError::Io(e.to_string()))?;

        loop {
            let incoming = read_message(&mut self.reader)?;
            match incoming.msg_type {
                MSG_SIGNAL => continue,
                MSG_METHOD_RETURN if incoming.reply_serial == Some(serial) => {
                    return Ok(incoming);
                }
                MSG_ERROR if incoming.reply_serial == Some(serial) => {
                    let name = incoming
                        .error_name
                        .unwrap_or_else(|| "org.freedesktop.DBus.Error.Failed".into());
                    let message = if incoming.signature.starts_with('s') {
                        DbusReader::new(&incoming.body, incoming.endian)
                            .read_str()
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    return Err(DbusError::Remote { name, message });
                }
                _ => continue,
            }
        }
    }
}

mod a11y_client {
    use super::*;

    fn resolve_session_bus_address() -> Result<String, String> {
        if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            if !addr.trim().is_empty() {
                return Ok(addr);
            }
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let bus = std::path::Path::new(&runtime_dir).join("bus");
            if bus.exists() {
                return Ok(format!("unix:path={}", bus.display()));
            }
        }
        Err("DBUS_SESSION_BUS_ADDRESS is not set".into())
    }

    pub fn resolve_a11y_bus_address() -> Result<String, String> {
        if let Ok(addr) = std::env::var("AT_SPI_BUS_ADDRESS") {
            if !addr.trim().is_empty() {
                return Ok(addr);
            }
        }
        let session_addr = resolve_session_bus_address()?;
        let mut session = DbusConnection::connect(&session_addr)
            .map_err(|e| format!("cannot connect to session D-Bus ({session_addr}): {e}"))?;
        let reply = session
            .call(
                IFACE_A11Y_BUS,
                "/org/a11y/bus",
                IFACE_A11Y_BUS,
                "GetAddress",
                "",
                Vec::new(),
            )
            .map_err(|e| format!("org.a11y.Bus.GetAddress failed: {e}"))?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        let a11y_addr = r
            .read_str()
            .map_err(|e| format!("invalid GetAddress reply: {e}"))?;
        if a11y_addr.trim().is_empty() {
            return Err("org.a11y.Bus.GetAddress returned an empty address".into());
        }
        Ok(a11y_addr)
    }

    pub struct AtspiClient {
        conn: DbusConnection,
    }

    impl AtspiClient {
        pub fn connect() -> Result<Self, String> {
            let addr = resolve_a11y_bus_address()?;
            Self::connect_address(&addr)
        }

        pub fn connect_address(address: &str) -> Result<Self, String> {
            let conn = DbusConnection::connect(address)
                .map_err(|e| format!("cannot connect to accessibility bus ({address}): {e}"))?;
            Ok(Self { conn })
        }

        pub fn desktop(&self) -> AtspiRef {
            AtspiRef::desktop_root()
        }

        pub fn get_property_string(
            &mut self,
            obj: &AtspiRef,
            iface: &str,
            prop: &str,
        ) -> Result<String, String> {
            let mut w = DbusWriter::new();
            w.write_str(iface);
            w.write_str(prop);
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_PROPERTIES,
                    "Get",
                    "ss",
                    w.into_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            let vsig = r.read_signature().map_err(|e| e.to_string())?;
            if vsig != "s" {
                return Err(format!("expected variant 's' for {iface}.{prop}, got {vsig:?}"));
            }
            r.read_str().map_err(|e| e.to_string())
        }

        pub fn get_property_i32(
            &mut self,
            obj: &AtspiRef,
            iface: &str,
            prop: &str,
        ) -> Result<i32, String> {
            let mut w = DbusWriter::new();
            w.write_str(iface);
            w.write_str(prop);
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_PROPERTIES,
                    "Get",
                    "ss",
                    w.into_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            let vsig = r.read_signature().map_err(|e| e.to_string())?;
            if vsig != "i" {
                return Err(format!("expected variant 'i' for {iface}.{prop}, got {vsig:?}"));
            }
            r.read_i32().map_err(|e| e.to_string())
        }

        pub fn name(&mut self, obj: &AtspiRef) -> Result<String, String> {
            self.get_property_string(obj, IFACE_ACCESSIBLE, "Name")
        }

        pub fn role_name(&mut self, obj: &AtspiRef) -> Result<String, String> {
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_ACCESSIBLE,
                    "GetRole",
                    "",
                    Vec::new(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            let role = r.read_u32().map_err(|e| e.to_string())?;
            if let Some(known) = role_name_from_id(role) {
                return Ok(known.to_string());
            }
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_ACCESSIBLE,
                    "GetRoleName",
                    "",
                    Vec::new(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_str().map_err(|e| e.to_string())
        }

        pub fn states(&mut self, obj: &AtspiRef) -> Result<Vec<u32>, String> {
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_ACCESSIBLE,
                    "GetState",
                    "",
                    Vec::new(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_array(4, |ar| ar.read_u32())
                .map_err(|e| e.to_string())
        }

        pub fn has_state(&mut self, obj: &AtspiRef, state: u32) -> Result<bool, String> {
            let words = self.states(obj)?;
            Ok(state_set_contains(&words, state))
        }

        pub fn children(&mut self, obj: &AtspiRef) -> Result<Vec<AtspiRef>, String> {
            match self.conn.call(
                &obj.bus_name,
                &obj.path,
                IFACE_ACCESSIBLE,
                "GetChildren",
                "",
                Vec::new(),
            ) {
                Ok(reply) => {
                    let mut r = DbusReader::new(&reply.body, reply.endian);
                    let refs = r
                        .read_array(8, |ar| {
                            ar.align(8)?;
                            let mut bus_name = ar.read_str()?;
                            let path = ar.read_str()?;
                            if bus_name.is_empty() {
                                bus_name.clone_from(&obj.bus_name);
                            }
                            Ok(AtspiRef { bus_name, path })
                        })
                        .map_err(|e| e.to_string())?;
                    Ok(refs.into_iter().filter(|c| !c.is_null()).collect())
                }
                Err(_) => {
                    let count = self.get_property_i32(obj, IFACE_ACCESSIBLE, "ChildCount")?;
                    if count <= 0 {
                        return Ok(Vec::new());
                    }
                    let mut out = Vec::with_capacity(count as usize);
                    for i in 0..count {
                        let mut w = DbusWriter::new();
                        w.write_i32(i);
                        let Ok(reply) = self.conn.call(
                            &obj.bus_name,
                            &obj.path,
                            IFACE_ACCESSIBLE,
                            "GetChildAtIndex",
                            "i",
                            w.into_bytes(),
                        ) else {
                            continue;
                        };
                        let mut r = DbusReader::new(&reply.body, reply.endian);
                        if r.align(8).is_err() {
                            continue;
                        }
                        let (Ok(mut bus_name), Ok(path)) = (r.read_str(), r.read_str()) else {
                            continue;
                        };
                        if bus_name.is_empty() {
                            bus_name.clone_from(&obj.bus_name);
                        }
                        let child = AtspiRef { bus_name, path };
                        if !child.is_null() {
                            out.push(child);
                        }
                    }
                    Ok(out)
                }
            }
        }

        pub fn interfaces(&mut self, obj: &AtspiRef) -> Result<Vec<String>, String> {
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_ACCESSIBLE,
                    "GetInterfaces",
                    "",
                    Vec::new(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_array(4, |ar| ar.read_str())
                .map_err(|e| e.to_string())
        }

        pub fn has_editable_text(&mut self, obj: &AtspiRef) -> Result<bool, String> {
            let ifaces = self.interfaces(obj)?;
            Ok(ifaces.iter().any(|s| s == IFACE_EDITABLE_TEXT))
        }

        pub fn do_action(&mut self, obj: &AtspiRef, index: i32) -> Result<bool, String> {
            let mut w = DbusWriter::new();
            w.write_i32(index);
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_ACTION,
                    "DoAction",
                    "i",
                    w.into_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_bool().map_err(|e| e.to_string())
        }

        pub fn grab_focus(&mut self, obj: &AtspiRef) -> Result<bool, String> {
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_COMPONENT,
                    "GrabFocus",
                    "",
                    Vec::new(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_bool().map_err(|e| e.to_string())
        }

        pub fn get_text(
            &mut self,
            obj: &AtspiRef,
            start_offset: i32,
            end_offset: i32,
        ) -> Result<String, String> {
            let mut w = DbusWriter::new();
            w.write_i32(start_offset);
            w.write_i32(end_offset);
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_TEXT,
                    "GetText",
                    "ii",
                    w.into_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_str().map_err(|e| e.to_string())
        }

        pub fn set_text_contents(&mut self, obj: &AtspiRef, text: &str) -> Result<bool, String> {
            let mut w = DbusWriter::new();
            w.write_str(text);
            let reply = self
                .conn
                .call(
                    &obj.bus_name,
                    &obj.path,
                    IFACE_EDITABLE_TEXT,
                    "SetTextContents",
                    "s",
                    w.into_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let mut r = DbusReader::new(&reply.body, reply.endian);
            r.read_bool().map_err(|e| e.to_string())
        }

        /// Depth-first traversal (bounded at depth 24) yielding all descendants with
        /// `STATE_SHOWING`, recursing into non-showing roots such as `desktop` and
        /// `ATSPI_ROLE_APPLICATION` just like `pyatspi`'s tree walk.
        pub fn showing_nodes(&mut self, root: &AtspiRef) -> Vec<AtspiRef> {
            let mut out = Vec::new();
            self.collect_showing(root, 0, &mut out);
            out
        }

        fn collect_showing(&mut self, obj: &AtspiRef, depth: usize, out: &mut Vec<AtspiRef>) {
            if depth > 24 || obj.is_null() {
                return;
            }
            if self.has_state(obj, STATE_SHOWING) == Ok(true) {
                out.push(obj.clone());
            }
            if let Ok(kids) = self.children(obj) {
                for child in kids {
                    self.collect_showing(&child, depth + 1, out);
                }
            }
        }
    }
}

pub use a11y_client::{resolve_a11y_bus_address, AtspiClient};

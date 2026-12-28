//! Low-level KDrive 41-byte client wire event encoders and the XKB evdev
//! physical keycode / modifier / lock state machine (`KDriveInputTranslator`).
//!
//! The browser sends only structured `DesktopInputEvent` records over IPC; wire
//! packet construction and server-barrier tracking stay inside the Rust protocol
//! and service layers.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::kdrive_wire::{valid_size, CLIENT_EVENT_SIZE, MAX_DIMENSION};

/// Payload-free KDrive transport control events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KDriveControlEvent {
    Keepalive,
    CacheRebuild,
    Disconnect,
}

impl KDriveControlEvent {
    pub fn parse(kind: &str) -> Result<Self, &'static str> {
        match kind {
            "keepalive" => Ok(Self::Keepalive),
            "cache-rebuild" => Ok(Self::CacheRebuild),
            "disconnect" => Ok(Self::Disconnect),
            _ => Err("Invalid KDrive control event."),
        }
    }

    fn wire_type(self) -> u32 {
        match self {
            Self::Keepalive => 12,
            Self::CacheRebuild => 13,
            Self::Disconnect => 15,
        }
    }
}

fn event_packet(kind: u32, first: u32, second: u32) -> [u8; CLIENT_EVENT_SIZE] {
    let mut out = [0u8; CLIENT_EVENT_SIZE];
    out[0..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&first.to_le_bytes());
    out[8..12].copy_from_slice(&second.to_le_bytes());
    out
}

/// Encode an X keycode (`8..=255`) and modifier mask (`0..=255`).
pub fn encode_key_event(
    down: bool,
    state: u32,
    keycode: u32,
) -> Result<[u8; CLIENT_EVENT_SIZE], &'static str> {
    if !(8..=255).contains(&keycode) || state > 255 {
        return Err("Invalid KDrive key event.");
    }
    Ok(event_packet(if down { 2 } else { 3 }, state, keycode))
}

/// Encode an X11 button (`1..=255`, wheel notches included) and modifier mask (`0..=255`).
pub fn encode_button_event(
    down: bool,
    state: u32,
    button: u32,
) -> Result<[u8; CLIENT_EVENT_SIZE], &'static str> {
    if !(1..=255).contains(&button) || state > 255 {
        return Err("Invalid KDrive button event.");
    }
    Ok(event_packet(if down { 4 } else { 5 }, state, button))
}

/// Encode a pointer position in remote framebuffer coordinates (`0..8192`).
pub fn encode_motion_event(x: i64, y: i64) -> Result<[u8; CLIENT_EVENT_SIZE], &'static str> {
    if x < 0 || y < 0 || x >= i64::from(MAX_DIMENSION) || y >= i64::from(MAX_DIMENSION) {
        return Err("Invalid KDrive pointer position.");
    }
    Ok(event_packet(6, x as u32, y as u32))
}

/// Encode a rectangular screen refresh request within the protocol's size limits.
pub fn encode_update_event(
    x: i64,
    y: i64,
    width: u32,
    height: u32,
) -> Result<[u8; CLIENT_EVENT_SIZE], &'static str> {
    if x < 0
        || y < 0
        || !valid_size(width, height)
        || (x as u64) + u64::from(width) > u64::from(MAX_DIMENSION)
        || (y as u64) + u64::from(height) > u64::from(MAX_DIMENSION)
    {
        return Err("Invalid KDrive update rectangle.");
    }
    let mut out = [0u8; CLIENT_EVENT_SIZE];
    out[0..4].copy_from_slice(&8u32.to_le_bytes());
    out[4..8].copy_from_slice(&width.to_le_bytes());
    out[8..12].copy_from_slice(&height.to_le_bytes());
    out[12..16].copy_from_slice(&(x as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(y as u32).to_le_bytes());
    Ok(out)
}

/// Encode a single-screen geometry update after version negotiation.
pub fn encode_geometry_event(
    width: u32,
    height: u32,
) -> Result<[u8; CLIENT_EVENT_SIZE], &'static str> {
    if !valid_size(width, height) {
        return Err("Invalid KDrive geometry.");
    }
    let w16 = width as u16;
    let h16 = height as u16;
    let mut out = [0u8; CLIENT_EVENT_SIZE];
    out[0..4].copy_from_slice(&7u32.to_le_bytes());
    out[4..6].copy_from_slice(&w16.to_le_bytes());
    out[6..8].copy_from_slice(&h16.to_le_bytes());
    // Primary screen index is 0 at byte 8; its origin is (0, 0).
    out[9..11].copy_from_slice(&w16.to_le_bytes());
    out[11..13].copy_from_slice(&h16.to_le_bytes());
    Ok(out)
}

/// Encode a payload-free transport control packet.
pub fn encode_control_event(kind: KDriveControlEvent) -> [u8; CLIENT_EVENT_SIZE] {
    event_packet(kind.wire_type(), 0, 0)
}

/// Structured desktop input event captured from a focused viewer surface.
#[derive(Debug, Clone, PartialEq)]
pub enum DesktopInputEvent {
    /// Committed Unicode text. KDrive translates ASCII printable text to
    /// XKB key events on the US layout (see `text_keycode`); other
    /// characters are rejected.
    Text { text: String },
    Key {
        code: String,
        down: bool,
        alt_graph: bool,
    },
    Pointer {
        x: i64,
        y: i64,
    },
    Button {
        button: i64,
        down: bool,
        x: i64,
        y: i64,
    },
    Scroll {
        x: i64,
        y: i64,
        delta_x: f64,
        delta_y: f64,
        delta_mode: u32,
    },
}

fn json_i64(val: Option<&Value>) -> Result<i64, &'static str> {
    let Some(v) = val else {
        return Err("Invalid KDrive input event.");
    };
    if let Some(i) = v.as_i64() {
        return Ok(i);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64) {
            return Ok(f as i64);
        }
    }
    Err("Invalid KDrive input event.")
}

fn json_f64(val: Option<&Value>) -> Result<f64, &'static str> {
    let Some(v) = val.and_then(Value::as_f64) else {
        return Err("Invalid KDrive input event.");
    };
    if !v.is_finite() {
        return Err("Invalid KDrive input event.");
    }
    Ok(v)
}

impl DesktopInputEvent {
    pub fn from_json(val: &Value) -> Result<Self, &'static str> {
        let Some(obj) = val.as_object() else {
            return Err("Invalid KDrive input event.");
        };
        let Some(kind) = obj.get("type").and_then(Value::as_str) else {
            return Err("Invalid KDrive input event.");
        };
        match kind {
            "text" => {
                let Some(text) = obj.get("text").and_then(Value::as_str)
                    .filter(|text| !text.is_empty() && text.len() <= 128 && text.encode_utf16().count() <= 32 && !text.chars().any(char::is_control)) else {
                    return Err("Invalid desktop text input.");
                };
                Ok(Self::Text { text: text.to_owned() })
            }
            "key" => {
                let Some(code) = obj
                    .get("code")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 64)
                else {
                    return Err("Invalid KDrive input event.");
                };
                let Some(down) = obj.get("down").and_then(Value::as_bool) else {
                    return Err("Invalid KDrive input event.");
                };
                let alt_graph = obj
                    .get("key")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k == "AltGraph");
                Ok(Self::Key {
                    code: code.to_string(),
                    down,
                    alt_graph,
                })
            }
            "pointer" => Ok(Self::Pointer {
                x: json_i64(obj.get("x"))?,
                y: json_i64(obj.get("y"))?,
            }),
            "button" => {
                let Some(down) = obj.get("down").and_then(Value::as_bool) else {
                    return Err("Invalid KDrive input event.");
                };
                Ok(Self::Button {
                    button: json_i64(obj.get("button"))?,
                    down,
                    x: json_i64(obj.get("x"))?,
                    y: json_i64(obj.get("y"))?,
                })
            }
            "scroll" => {
                let dm = json_i64(obj.get("deltaMode"))?;
                if !(0..=2).contains(&dm) {
                    return Err("Invalid KDrive input event.");
                }
                Ok(Self::Scroll {
                    x: json_i64(obj.get("x"))?,
                    y: json_i64(obj.get("y"))?,
                    delta_x: json_f64(obj.get("deltaX"))?,
                    delta_y: json_f64(obj.get("deltaY"))?,
                    delta_mode: dm as u32,
                })
            }
            _ => Err("Invalid KDrive input event."),
        }
    }
}

/// Output action produced by [`KDriveInputTranslator`].
///
/// A `Barrier` requires sending a 1x1 update request and waiting for the
/// server's corresponding 1x1 response before writing any subsequent action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KDriveInputAction {
    Packet([u8; CLIENT_EVENT_SIZE]),
    Barrier,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KDriveInputOptions {
    pub caps_lock: bool,
    pub num_lock: bool,
    pub right_alt_is_alt_gr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Modifier {
    bit: u32,
    keycode: u32,
}

fn xkb_keycode(code: &str) -> Option<u32> {
    Some(match code {
        "Escape" => 9,
        "Digit1" => 10,
        "Digit2" => 11,
        "Digit3" => 12,
        "Digit4" => 13,
        "Digit5" => 14,
        "Digit6" => 15,
        "Digit7" => 16,
        "Digit8" => 17,
        "Digit9" => 18,
        "Digit0" => 19,
        "Minus" => 20,
        "Equal" => 21,
        "Backspace" => 22,
        "Tab" => 23,
        "KeyQ" => 24,
        "KeyW" => 25,
        "KeyE" => 26,
        "KeyR" => 27,
        "KeyT" => 28,
        "KeyY" => 29,
        "KeyU" => 30,
        "KeyI" => 31,
        "KeyO" => 32,
        "KeyP" => 33,
        "BracketLeft" => 34,
        "BracketRight" => 35,
        "Enter" => 36,
        "KeyA" => 38,
        "KeyS" => 39,
        "KeyD" => 40,
        "KeyF" => 41,
        "KeyG" => 42,
        "KeyH" => 43,
        "KeyJ" => 44,
        "KeyK" => 45,
        "KeyL" => 46,
        "Semicolon" => 47,
        "Quote" => 48,
        "Backquote" => 49,
        "Backslash" => 51,
        "KeyZ" => 52,
        "KeyX" => 53,
        "KeyC" => 54,
        "KeyV" => 55,
        "KeyB" => 56,
        "KeyN" => 57,
        "KeyM" => 58,
        "Comma" => 59,
        "Period" => 60,
        "Slash" => 61,
        "NumpadMultiply" => 63,
        "Space" => 65,
        "F1" => 67,
        "F2" => 68,
        "F3" => 69,
        "F4" => 70,
        "F5" => 71,
        "F6" => 72,
        "F7" => 73,
        "F8" => 74,
        "F9" => 75,
        "F10" => 76,
        "ScrollLock" => 78,
        "Numpad7" => 79,
        "Numpad8" => 80,
        "Numpad9" => 81,
        "NumpadSubtract" => 82,
        "Numpad4" => 83,
        "Numpad5" => 84,
        "Numpad6" => 85,
        "NumpadAdd" => 86,
        "Numpad1" => 87,
        "Numpad2" => 88,
        "Numpad3" => 89,
        "Numpad0" => 90,
        "NumpadDecimal" => 91,
        "IntlBackslash" => 94,
        "F11" => 95,
        "F12" => 96,
        "IntlRo" => 97,
        "Convert" => 100,
        "KanaMode" => 101,
        "NonConvert" => 102,
        "NumpadEnter" => 104,
        "NumpadDivide" => 106,
        "PrintScreen" => 107,
        "Home" => 110,
        "ArrowUp" => 111,
        "PageUp" => 112,
        "ArrowLeft" => 113,
        "ArrowRight" => 114,
        "End" => 115,
        "ArrowDown" => 116,
        "PageDown" => 117,
        "Insert" => 118,
        "Delete" => 119,
        "NumpadEqual" => 125,
        "Pause" => 127,
        "NumpadComma" => 129,
        "IntlYen" => 132,
        "ContextMenu" => 135,
        "F13" => 191,
        "F14" => 192,
        "F15" => 193,
        "F16" => 194,
        "F17" => 195,
        "F18" => 196,
        "F19" => 197,
        "F20" => 198,
        "F21" => 199,
        "F22" => 200,
        "F23" => 201,
        "F24" => 202,
        _ => return None,
    })
}

fn modifier_for_code(code: &str) -> Option<Modifier> {
    Some(match code {
        "ShiftLeft" => Modifier { bit: 1, keycode: 50 },
        "ShiftRight" => Modifier { bit: 1, keycode: 62 },
        "ControlLeft" => Modifier { bit: 4, keycode: 37 },
        "ControlRight" => Modifier { bit: 4, keycode: 105 },
        "AltLeft" => Modifier { bit: 8, keycode: 64 },
        "AltRight" => Modifier { bit: 8, keycode: 108 },
        "MetaLeft" => Modifier { bit: 64, keycode: 133 },
        "MetaRight" => Modifier { bit: 64, keycode: 134 },
        _ => return None,
    })
}

fn server_modifier_keycode(bit: u32) -> Option<u32> {
    Some(match bit {
        1 => 50,
        4 => 37,
        8 => 64,
        64 => 133,
        128 => 92,
        _ => return None,
    })
}

fn lock_for_code(code: &str) -> Option<Modifier> {
    Some(match code {
        "CapsLock" => Modifier { bit: 2, keycode: 66 },
        "NumLock" => Modifier { bit: 16, keycode: 77 },
        _ => return None,
    })
}

const BUTTONS: [u32; 5] = [1, 2, 3, 8, 9];

/// Maps one ASCII printable character to its US-layout XKB keycode and the
/// extra modifier bit the key event must carry (0, Shift=1). Returns `None`
/// for characters outside the US layout; the translator rejects those
/// rather than guessing a key.
fn text_keycode(ch: char) -> Option<(u32, u32)> {
    const SHIFT: u32 = 1;
    Some(match ch {
        ' ' => (65, 0),
        'a' => (38, 0), 'b' => (56, 0), 'c' => (54, 0), 'd' => (40, 0),
        'e' => (26, 0), 'f' => (41, 0), 'g' => (42, 0), 'h' => (43, 0),
        'i' => (31, 0), 'j' => (44, 0), 'k' => (45, 0), 'l' => (46, 0),
        'm' => (58, 0), 'n' => (57, 0), 'o' => (32, 0), 'p' => (33, 0),
        'q' => (24, 0), 'r' => (27, 0), 's' => (39, 0), 't' => (28, 0),
        'u' => (30, 0), 'v' => (55, 0), 'w' => (25, 0), 'x' => (53, 0),
        'y' => (29, 0), 'z' => (52, 0),
        'A' => (38, SHIFT), 'B' => (56, SHIFT), 'C' => (54, SHIFT), 'D' => (40, SHIFT),
        'E' => (26, SHIFT), 'F' => (41, SHIFT), 'G' => (42, SHIFT), 'H' => (43, SHIFT),
        'I' => (31, SHIFT), 'J' => (44, SHIFT), 'K' => (45, SHIFT), 'L' => (46, SHIFT),
        'M' => (58, SHIFT), 'N' => (57, SHIFT), 'O' => (32, SHIFT), 'P' => (33, SHIFT),
        'Q' => (24, SHIFT), 'R' => (27, SHIFT), 'S' => (39, SHIFT), 'T' => (28, SHIFT),
        'U' => (30, SHIFT), 'V' => (55, SHIFT), 'W' => (25, SHIFT), 'X' => (53, SHIFT),
        'Y' => (29, SHIFT), 'Z' => (52, SHIFT),
        '1' => (10, 0), '!' => (10, SHIFT),
        '2' => (11, 0), '@' => (11, SHIFT),
        '3' => (12, 0), '#' => (12, SHIFT),
        '4' => (13, 0), '$' => (13, SHIFT),
        '5' => (14, 0), '%' => (14, SHIFT),
        '6' => (15, 0), '^' => (15, SHIFT),
        '7' => (16, 0), '&' => (16, SHIFT),
        '8' => (17, 0), '*' => (17, SHIFT),
        '9' => (18, 0), '(' => (18, SHIFT),
        '0' => (19, 0), ')' => (19, SHIFT),
        '-' => (20, 0), '_' => (20, SHIFT),
        '=' => (21, 0), '+' => (21, SHIFT),
        '[' => (34, 0), '{' => (34, SHIFT),
        ']' => (35, 0), '}' => (35, SHIFT),
        ';' => (47, 0), ':' => (47, SHIFT),
        '\'' => (48, 0), '"' => (48, SHIFT),
        '`' => (49, 0), '~' => (49, SHIFT),
        '\\' => (51, 0), '|' => (51, SHIFT),
        ',' => (59, 0), '<' => (59, SHIFT),
        '.' => (60, 0), '>' => (60, SHIFT),
        '/' => (61, 0), '?' => (61, SHIFT),
        _ => return None,
    })
}

/// Stateful translator from ordered [`DesktopInputEvent`]s to KDrive wire packets and barriers.
#[derive(Debug)]
pub struct KDriveInputTranslator {
    held_modifiers: BTreeMap<String, Modifier>,
    held_keys: BTreeSet<String>,
    held_buttons: BTreeSet<u32>,
    locks: u32,
    sent_mask: u32,
    pending_tap: Option<String>,
    position: Option<(i64, i64)>,
    alt_gr: bool,
    suppressed_altgr_ctrl: bool,
}

impl KDriveInputTranslator {
    pub fn new(options: KDriveInputOptions) -> Self {
        let locks = (if options.caps_lock { 2 } else { 0 })
            | (if options.num_lock { 16 } else { 0 });
        Self {
            held_modifiers: BTreeMap::new(),
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            locks,
            sent_mask: locks,
            pending_tap: None,
            position: None,
            alt_gr: options.right_alt_is_alt_gr,
            suppressed_altgr_ctrl: false,
        }
    }

    fn mask(&self) -> u32 {
        let mut mask = self.locks;
        for m in self.held_modifiers.values() {
            mask |= m.bit;
        }
        mask
    }

    fn push_key(
        &mut self,
        out: &mut Vec<KDriveInputAction>,
        down: bool,
        code: u32,
    ) -> Result<(), &'static str> {
        let mask = self.mask();
        out.push(KDriveInputAction::Packet(encode_key_event(down, mask, code)?));
        self.sent_mask = mask;
        Ok(())
    }

    fn push_button(
        &mut self,
        out: &mut Vec<KDriveInputAction>,
        down: bool,
        button: u32,
    ) -> Result<(), &'static str> {
        let mask = self.mask();
        out.push(KDriveInputAction::Packet(encode_button_event(
            down, mask, button,
        )?));
        self.sent_mask = mask;
        Ok(())
    }

    fn push_move(
        &mut self,
        out: &mut Vec<KDriveInputAction>,
        x: i64,
        y: i64,
    ) -> Result<(), &'static str> {
        if self.position != Some((x, y)) {
            out.push(KDriveInputAction::Packet(encode_motion_event(x, y)?));
            self.position = Some((x, y));
        }
        Ok(())
    }

    pub fn translate(
        &mut self,
        input: &DesktopInputEvent,
    ) -> Result<Vec<KDriveInputAction>, &'static str> {
        let mut out = Vec::new();
        match input {
            DesktopInputEvent::Text { text } => {
                // Each character becomes a key down/up pair carrying the
                // current held-modifier mask plus the character's own shift
                // bit. The mask is per-event on the wire, so no separate
                // shift packets are needed and held state is untouched.
                // Validate the whole string first so an unsupported
                // character cannot leave partial packets or mutated
                // translator state behind.
                let mut strokes = Vec::with_capacity(text.len());
                for ch in text.chars() {
                    strokes.push(
                        text_keycode(ch)
                            .ok_or("KDrive text input contains an unsupported character.")?,
                    );
                }
                self.pending_tap = None;
                for (keycode, extra) in strokes {
                    let mask = self.mask() | extra;
                    out.push(KDriveInputAction::Packet(encode_key_event(true, mask, keycode)?));
                    out.push(KDriveInputAction::Packet(encode_key_event(false, mask, keycode)?));
                    self.sent_mask = mask;
                }
                Ok(out)
            }
            DesktopInputEvent::Key {
                code,
                down,
                alt_graph,
            } => {
                if let Some(base_mod) = modifier_for_code(code) {
                    let is_alt_gr = code == "AltRight" && (self.alt_gr || *alt_graph);
                    if code == "ControlLeft" {
                        if *down {
                            if self.suppressed_altgr_ctrl
                                && self.held_modifiers.contains_key("AltRight")
                            {
                                return Ok(out);
                            }
                            self.suppressed_altgr_ctrl = false;
                        } else if !self.held_modifiers.contains_key("ControlLeft")
                            && self.suppressed_altgr_ctrl
                        {
                            self.suppressed_altgr_ctrl = false;
                            return Ok(out);
                        }
                    }
                    let actual = if is_alt_gr {
                        Modifier {
                            bit: 128,
                            keycode: base_mod.keycode,
                        }
                    } else {
                        base_mod
                    };
                    if *down {
                        if is_alt_gr
                            && self.pending_tap.as_deref() == Some("ControlLeft")
                            && (self.sent_mask & 4) == 0
                            && !self.held_modifiers.contains_key("ControlRight")
                        {
                            self.held_modifiers.remove("ControlLeft");
                            self.suppressed_altgr_ctrl = true;
                        }
                        if !self.held_modifiers.contains_key(code) {
                            self.held_modifiers.insert(code.clone(), actual);
                            self.pending_tap = Some(code.clone());
                        }
                    } else {
                        let Some(held) = self.held_modifiers.remove(code) else {
                            return Ok(out);
                        };
                        let mask = self.mask();
                        if self.pending_tap.as_deref() == Some(code.as_str())
                            && (mask & held.bit) == 0
                            && (self.sent_mask & held.bit) == 0
                        {
                            self.push_key(&mut out, true, held.keycode)?;
                        } else if (mask & held.bit) == 0 && (self.sent_mask & held.bit) != 0 {
                            let srv_key = server_modifier_keycode(held.bit)
                                .ok_or("Invalid KDrive modifier state.")?;
                            out.push(KDriveInputAction::Packet(encode_key_event(
                                false,
                                self.sent_mask,
                                srv_key,
                            )?));
                            self.sent_mask &= !held.bit;
                            out.push(KDriveInputAction::Barrier);
                        }
                        self.pending_tap = None;
                    }
                    return Ok(out);
                }

                if let Some(lock) = lock_for_code(code) {
                    if !*down {
                        self.held_keys.remove(code);
                        return Ok(out);
                    }
                    if self.held_keys.contains(code) {
                        return Ok(out);
                    }
                    self.held_keys.insert(code.clone());
                    self.pending_tap = None;
                    self.push_key(&mut out, true, lock.keycode)?;
                    out.push(KDriveInputAction::Barrier);
                    self.locks ^= lock.bit;
                    self.sent_mask = (self.sent_mask & !lock.bit) | (self.locks & lock.bit);
                    return Ok(out);
                }

                let Some(x_code) = xkb_keycode(code) else {
                    return Ok(out);
                };
                if !*down && !self.held_keys.contains(code) {
                    return Ok(out);
                }
                if *down {
                    self.held_keys.insert(code.clone());
                } else {
                    self.held_keys.remove(code);
                }
                self.pending_tap = None;
                self.push_key(&mut out, *down, x_code)?;
                Ok(out)
            }
            DesktopInputEvent::Pointer { x, y } => {
                encode_motion_event(*x, *y)?;
                self.push_move(&mut out, *x, *y)?;
                Ok(out)
            }
            DesktopInputEvent::Button {
                button,
                down,
                x,
                y,
            } => {
                encode_motion_event(*x, *y)?;
                let Ok(idx) = usize::try_from(*button) else {
                    return Ok(out);
                };
                let Some(&x_btn) = BUTTONS.get(idx) else {
                    return Ok(out);
                };
                if self.held_buttons.contains(&x_btn) == *down {
                    return Ok(out);
                }
                self.push_move(&mut out, *x, *y)?;
                self.pending_tap = None;
                if *down {
                    self.held_buttons.insert(x_btn);
                } else {
                    self.held_buttons.remove(&x_btn);
                }
                self.push_button(&mut out, *down, x_btn)?;
                Ok(out)
            }
            DesktopInputEvent::Scroll {
                x,
                y,
                delta_x,
                delta_y,
                delta_mode,
            } => {
                encode_motion_event(*x, *y)?;
                if !delta_x.is_finite() || !delta_y.is_finite() || *delta_mode > 2 {
                    return Ok(out);
                }
                self.push_move(&mut out, *x, *y)?;
                let scale = match *delta_mode {
                    0 => 100.0,
                    1 => 3.0,
                    _ => 1.0,
                };
                if *delta_y != 0.0 {
                    self.pending_tap = None;
                    let rounded = (delta_y.abs() / scale).round() as usize;
                    let count = rounded.clamp(1, 10);
                    let btn = if *delta_y < 0.0 { 4 } else { 5 };
                    for _ in 0..count {
                        self.push_button(&mut out, true, btn)?;
                        self.push_button(&mut out, false, btn)?;
                    }
                }
                if *delta_x != 0.0 {
                    self.pending_tap = None;
                    let rounded = (delta_x.abs() / scale).round() as usize;
                    let count = rounded.clamp(1, 10);
                    let btn = if *delta_x < 0.0 { 6 } else { 7 };
                    for _ in 0..count {
                        self.push_button(&mut out, true, btn)?;
                        self.push_button(&mut out, false, btn)?;
                    }
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fields(bytes: &[u8; CLIENT_EVENT_SIZE], count: usize) -> Vec<u32> {
        assert!(bytes[count * 4..].iter().all(|&b| b == 0));
        (0..count)
            .map(|i| crate::kdrive_wire::u32le(bytes, i * 4))
            .collect()
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Unpacked {
        Packet([u32; 3]),
        Barrier,
    }

    fn unpack(actions: &[KDriveInputAction]) -> Vec<Unpacked> {
        actions
            .iter()
            .map(|a| match a {
                KDriveInputAction::Barrier => Unpacked::Barrier,
                KDriveInputAction::Packet(b) => {
                    let f = fields(b, 3);
                    Unpacked::Packet([f[0], f[1], f[2]])
                }
            })
            .collect()
    }

    fn key(code: &str, down: bool) -> DesktopInputEvent {
        DesktopInputEvent::Key {
            code: code.to_string(),
            down,
            alt_graph: false,
        }
    }

    #[test]
    fn key_and_button_events_encode_type_modifier_state_and_x_code() {
        assert_eq!(fields(&encode_key_event(true, 5, 38).unwrap(), 3), vec![2, 5, 38]);
        assert_eq!(fields(&encode_key_event(false, 0, 38).unwrap(), 3), vec![3, 0, 38]);
        assert_eq!(
            fields(&encode_button_event(true, 4, 1).unwrap(), 3),
            vec![4, 4, 1]
        );
        assert_eq!(
            fields(&encode_button_event(false, 0, 5).unwrap(), 3),
            vec![5, 0, 5]
        );
    }

    #[test]
    fn motion_and_update_events_encode_little_endian_remote_geometry() {
        assert_eq!(
            fields(&encode_motion_event(1234, 567).unwrap(), 3),
            vec![6, 1234, 567]
        );
        assert_eq!(
            fields(&encode_update_event(20, 30, 1024, 768).unwrap(), 5),
            vec![8, 1024, 768, 20, 30]
        );
    }

    #[test]
    fn invalid_input_is_rejected_rather_than_silently_truncated() {
        for code in [0, 7, 256] {
            assert!(encode_key_event(true, 0, code).is_err());
        }
        assert!(encode_button_event(true, 256, 1).is_err());
        for button in [0, 256] {
            assert!(encode_button_event(true, 0, button).is_err());
        }
        for x in [-1, 8192] {
            assert!(encode_motion_event(x, 0).is_err());
        }
        assert!(encode_update_event(8191, 0, 2, 1).is_err());
        assert!(encode_update_event(0, 0, 0, 1).is_err());
        assert!(encode_update_event(0, 0, 8192, 8192).is_err());
    }

    #[test]
    fn geometry_matches_the_negotiated_single_screen_wire_layout() {
        let bytes = encode_geometry_event(1280, 720).unwrap();
        assert_eq!(
            &bytes[..13],
            &[7, 0, 0, 0, 0, 5, 208, 2, 0, 0, 5, 208, 2]
        );
        assert!(bytes[13..].iter().all(|&b| b == 0));
        for (w, h) in [(0, 1), (8193, 1), (8192, 8192)] {
            assert!(encode_geometry_event(w, h).is_err());
        }
    }

    #[test]
    fn payload_free_controls_have_fixed_types_and_zeroed_payloads() {
        for (name, expected_type) in [
            ("keepalive", 12),
            ("cache-rebuild", 13),
            ("disconnect", 15),
        ] {
            let parsed = KDriveControlEvent::parse(name).unwrap();
            assert_eq!(fields(&encode_control_event(parsed), 3), vec![expected_type, 0, 0]);
        }
        assert!(KDriveControlEvent::parse("unknown").is_err());
    }

    #[test]
    fn ordinary_keys_use_physical_x_keycodes_including_repeats_and_releases() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        assert_eq!(
            unpack(&t.translate(&key("KeyA", true)).unwrap()),
            vec![Unpacked::Packet([2, 0, 38])]
        );
        assert_eq!(
            unpack(&t.translate(&key("KeyA", true)).unwrap()),
            vec![Unpacked::Packet([2, 0, 38])]
        );
        assert_eq!(
            unpack(&t.translate(&key("KeyA", false)).unwrap()),
            vec![Unpacked::Packet([3, 0, 38])]
        );
        assert!(t.translate(&key("KeyA", false)).unwrap().is_empty());
        assert!(t.translate(&key("__proto__", true)).unwrap().is_empty());
    }

    #[test]
    fn modifier_release_inserts_a_server_barrier_before_subsequent_events() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        assert!(t.translate(&key("ShiftLeft", true)).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&key("KeyA", true)).unwrap()),
            vec![Unpacked::Packet([2, 1, 38])]
        );
        assert_eq!(
            unpack(&t.translate(&key("KeyA", false)).unwrap()),
            vec![Unpacked::Packet([3, 1, 38])]
        );
        assert_eq!(
            unpack(&t.translate(&key("ShiftLeft", false)).unwrap()),
            vec![Unpacked::Packet([3, 1, 50]), Unpacked::Barrier]
        );
        assert!(t.translate(&key("ShiftRight", true)).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&key("KeyB", true)).unwrap()),
            vec![Unpacked::Packet([2, 1, 56])]
        );
    }

    #[test]
    fn paired_modifiers_remain_active_until_the_last_side_releases() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        t.translate(&key("ShiftLeft", true)).unwrap();
        t.translate(&key("ShiftRight", true)).unwrap();
        t.translate(&key("KeyA", true)).unwrap();
        assert!(t.translate(&key("ShiftLeft", false)).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&key("ShiftRight", false)).unwrap()),
            vec![Unpacked::Packet([3, 1, 50]), Unpacked::Barrier]
        );
    }

    #[test]
    fn lock_keys_and_altgr_update_the_x_modifier_mask() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions {
            right_alt_is_alt_gr: true,
            ..Default::default()
        });
        assert_eq!(
            unpack(&t.translate(&key("CapsLock", true)).unwrap()),
            vec![Unpacked::Packet([2, 0, 66]), Unpacked::Barrier]
        );
        assert!(t.translate(&key("CapsLock", true)).unwrap().is_empty());
        t.translate(&key("CapsLock", false)).unwrap();
        t.translate(&key("AltRight", true)).unwrap();
        assert_eq!(
            unpack(&t.translate(&key("KeyA", true)).unwrap()),
            vec![Unpacked::Packet([2, 130, 38])]
        );
        assert_eq!(
            unpack(&t.translate(&key("AltRight", false)).unwrap()),
            vec![Unpacked::Packet([3, 130, 92]), Unpacked::Barrier]
        );
    }

    #[test]
    fn buttons_follow_the_pointer_and_scroll_uses_bounded_x_button_notches() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        let btn_down = DesktopInputEvent::Button {
            button: 2,
            down: true,
            x: 3,
            y: 4,
        };
        let btn_up = DesktopInputEvent::Button {
            button: 2,
            down: false,
            x: 3,
            y: 4,
        };
        assert_eq!(
            unpack(&t.translate(&btn_down).unwrap()),
            vec![Unpacked::Packet([6, 3, 4]), Unpacked::Packet([4, 0, 3])]
        );
        assert!(t.translate(&btn_down).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&btn_up).unwrap()),
            vec![Unpacked::Packet([5, 0, 3])]
        );
        let actions = t
            .translate(&DesktopInputEvent::Scroll {
                x: 3,
                y: 4,
                delta_x: 0.0,
                delta_y: -100_000.0,
                delta_mode: 0,
            })
            .unwrap();
        assert_eq!(actions.len(), 20);
        assert_eq!(
            unpack(&actions[..2]),
            vec![Unpacked::Packet([4, 0, 4]), Unpacked::Packet([5, 0, 4])]
        );
        assert!(t
            .translate(&DesktopInputEvent::Button {
                button: 0,
                down: true,
                x: -1,
                y: 0,
            })
            .is_err());
    }

    #[test]
    fn a_lone_modifier_sends_a_tap_without_disturbing_another_held_side() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        t.translate(&key("MetaLeft", true)).unwrap();
        assert_eq!(
            unpack(&t.translate(&key("MetaLeft", false)).unwrap()),
            vec![Unpacked::Packet([2, 0, 133])]
        );
        t.translate(&key("ShiftLeft", true)).unwrap();
        t.translate(&key("ShiftRight", true)).unwrap();
        assert!(t.translate(&key("ShiftRight", false)).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&key("KeyA", true)).unwrap()),
            vec![Unpacked::Packet([2, 1, 38])]
        );
    }

    #[test]
    fn json_desktop_input_decoding_validates_fields_and_rejects_malformed_events() {
        assert_eq!(
            DesktopInputEvent::from_json(&json!({"type": "key", "code": "KeyC", "down": true}))
                .unwrap(),
            key("KeyC", true)
        );
        assert_eq!(
            DesktopInputEvent::from_json(&json!({"type": "pointer", "x": 10, "y": 20})).unwrap(),
            DesktopInputEvent::Pointer { x: 10, y: 20 }
        );
        assert!(DesktopInputEvent::from_json(&json!({"type": "pointer", "x": 1.5, "y": 0})).is_err());
        assert!(DesktopInputEvent::from_json(&json!({"type": "scroll", "x": 0, "y": 0, "deltaX": 0, "deltaY": 1, "deltaMode": 7})).is_err());
    }

    #[test]
    fn horizontal_scroll_and_extended_xkb_keys_translate_to_evdev_and_x_buttons() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        let left = t
            .translate(&DesktopInputEvent::Scroll {
                x: 10,
                y: 20,
                delta_x: -200.0,
                delta_y: 0.0,
                delta_mode: 0,
            })
            .unwrap();
        assert_eq!(
            unpack(&left),
            vec![
                Unpacked::Packet([6, 10, 20]),
                Unpacked::Packet([4, 0, 6]),
                Unpacked::Packet([5, 0, 6]),
                Unpacked::Packet([4, 0, 6]),
                Unpacked::Packet([5, 0, 6]),
            ]
        );
        let right = t
            .translate(&DesktopInputEvent::Scroll {
                x: 10,
                y: 20,
                delta_x: 3.0,
                delta_y: 0.0,
                delta_mode: 1,
            })
            .unwrap();
        assert_eq!(
            unpack(&right),
            vec![Unpacked::Packet([4, 0, 7]), Unpacked::Packet([5, 0, 7])]
        );

        for (code, expected) in [
            ("ScrollLock", 78),
            ("IntlRo", 97),
            ("KanaMode", 101),
            ("NumpadEqual", 125),
            ("NumpadComma", 129),
            ("IntlYen", 132),
            ("F13", 191),
            ("F24", 202),
        ] {
            assert_eq!(
                unpack(&t.translate(&key(code, true)).unwrap()),
                vec![Unpacked::Packet([2, 0, expected])]
            );
            assert_eq!(
                unpack(&t.translate(&key(code, false)).unwrap()),
                vec![Unpacked::Packet([3, 0, expected])]
            );
        }
    }

    #[test]
    fn windows_synthetic_control_left_before_altgr_is_suppressed_without_breaking_real_chords() {
        // Browser reporting key="AltGraph" even when remote XKB did not set right_alt_is_alt_gr.
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        let altgr_down = DesktopInputEvent::from_json(
            &json!({"type": "key", "code": "AltRight", "key": "AltGraph", "down": true}),
        )
        .unwrap();
        let altgr_up = DesktopInputEvent::from_json(
            &json!({"type": "key", "code": "AltRight", "key": "AltGraph", "down": false}),
        )
        .unwrap();

        assert!(t.translate(&key("ControlLeft", true)).unwrap().is_empty());
        assert!(t.translate(&altgr_down).unwrap().is_empty());
        // Synthetic ControlLeft repeat while AltGr is held is absorbed.
        assert!(t.translate(&key("ControlLeft", true)).unwrap().is_empty());
        // KeyQ pressed under AltGr sends ISO_Level3_Shift (128) without ControlMask (4).
        assert_eq!(
            unpack(&t.translate(&key("KeyQ", true)).unwrap()),
            vec![Unpacked::Packet([2, 128, 24])]
        );
        assert_eq!(
            unpack(&t.translate(&key("KeyQ", false)).unwrap()),
            vec![Unpacked::Packet([3, 128, 24])]
        );
        // Synthetic ControlLeft release emits no spurious Control_L tap.
        assert!(t.translate(&key("ControlLeft", false)).unwrap().is_empty());
        assert_eq!(
            unpack(&t.translate(&altgr_up).unwrap()),
            vec![Unpacked::Packet([3, 128, 92]), Unpacked::Barrier]
        );

        // Reverse release order (focus-loss releaseAll: AltRight up, then ControlLeft up).
        let mut t2 = KDriveInputTranslator::new(KDriveInputOptions {
            right_alt_is_alt_gr: true,
            ..Default::default()
        });
        assert!(t2.translate(&key("ControlLeft", true)).unwrap().is_empty());
        assert!(t2.translate(&key("AltRight", true)).unwrap().is_empty());
        assert_eq!(
            unpack(&t2.translate(&key("Digit7", true)).unwrap()),
            vec![Unpacked::Packet([2, 128, 16])]
        );
        assert_eq!(
            unpack(&t2.translate(&key("Digit7", false)).unwrap()),
            vec![Unpacked::Packet([3, 128, 16])]
        );
        assert_eq!(
            unpack(&t2.translate(&key("AltRight", false)).unwrap()),
            vec![Unpacked::Packet([3, 128, 92]), Unpacked::Barrier]
        );
        assert!(t2.translate(&key("ControlLeft", false)).unwrap().is_empty());

        // Real Ctrl+Alt chord on non-AltGr layout keeps both Control (4) and Mod1 (8).
        let mut us = KDriveInputTranslator::new(KDriveInputOptions::default());
        assert!(us.translate(&key("ControlLeft", true)).unwrap().is_empty());
        assert!(us.translate(&key("AltRight", true)).unwrap().is_empty());
        assert_eq!(
            unpack(&us.translate(&key("Delete", true)).unwrap()),
            vec![Unpacked::Packet([2, 12, 119])]
        );
    }

    #[test]
    fn unicode_text_translates_to_us_layout_key_events() {
        let mut t = KDriveInputTranslator::new(KDriveInputOptions::default());
        let text = |s: &str| DesktopInputEvent::Text { text: s.to_string() };
        // Lowercase letters carry no shift; uppercase adds the shift bit.
        assert_eq!(
            unpack(&t.translate(&text("aA")).unwrap()),
            vec![
                Unpacked::Packet([2, 0, 38]),
                Unpacked::Packet([3, 0, 38]),
                Unpacked::Packet([2, 1, 38]),
                Unpacked::Packet([3, 1, 38]),
            ]
        );
        // Digits and shifted symbols share keycodes.
        assert_eq!(
            unpack(&t.translate(&text("1!")).unwrap()),
            vec![
                Unpacked::Packet([2, 0, 10]),
                Unpacked::Packet([3, 0, 10]),
                Unpacked::Packet([2, 1, 10]),
                Unpacked::Packet([3, 1, 10]),
            ]
        );
        // Held modifiers combine with the character's own shift bit.
        t.translate(&key("ControlLeft", true)).unwrap();
        assert_eq!(
            unpack(&t.translate(&text("b")).unwrap()),
            vec![Unpacked::Packet([2, 4, 56]), Unpacked::Packet([3, 4, 56])]
        );
        // Characters outside the US layout are rejected, not guessed.
        assert!(t.translate(&text("é")).is_err());
        assert!(t.translate(&text("中")).is_err());
        // JSON parsing still bounds text length and rejects control chars.
        assert!(DesktopInputEvent::from_json(&json!({"type": "text", "text": "hi\n"})).is_err());
        assert_eq!(
            DesktopInputEvent::from_json(&json!({"type": "text", "text": "Hi!"})).unwrap(),
            text("Hi!")
        );
    }
}

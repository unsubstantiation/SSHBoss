//! Translate focused WebView desktop events into bounded RDP fast-path input.
//!
//! Keyboard mappings are adapted from IronRDP's web-client scancodes.ts
//! (MIT OR Apache-2.0); see NOTICE for the upstream attribution and license.
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
use ironrdp_pdu::input::{MousePdu, MouseXPdu};
use serde_json::Value;

use crate::kdrive_input::DesktopInputEvent;
use crate::ProtoError;

fn scancode(code: &str) -> Option<u16> {
    Some(match code {
        "Escape" => 0x0001,
        "Digit1" => 0x0002,
        "Digit2" => 0x0003,
        "Digit3" => 0x0004,
        "Digit4" => 0x0005,
        "Digit5" => 0x0006,
        "Digit6" => 0x0007,
        "Digit7" => 0x0008,
        "Digit8" => 0x0009,
        "Digit9" => 0x000a,
        "Digit0" => 0x000b,
        "Minus" => 0x000c,
        "Equal" => 0x000d,
        "Backspace" => 0x000e,
        "Tab" => 0x000f,
        "KeyQ" => 0x0010,
        "KeyW" => 0x0011,
        "KeyE" => 0x0012,
        "KeyR" => 0x0013,
        "KeyT" => 0x0014,
        "KeyY" => 0x0015,
        "KeyU" => 0x0016,
        "KeyI" => 0x0017,
        "KeyO" => 0x0018,
        "KeyP" => 0x0019,
        "BracketLeft" => 0x001a,
        "BracketRight" => 0x001b,
        "Enter" => 0x001c,
        "ControlLeft" => 0x001d,
        "KeyA" => 0x001e,
        "KeyS" => 0x001f,
        "KeyD" => 0x0020,
        "KeyF" => 0x0021,
        "KeyG" => 0x0022,
        "KeyH" => 0x0023,
        "KeyJ" => 0x0024,
        "KeyK" => 0x0025,
        "KeyL" => 0x0026,
        "Semicolon" => 0x0027,
        "Quote" => 0x0028,
        "Backquote" => 0x0029,
        "ShiftLeft" => 0x002a,
        "Backslash" => 0x002b,
        "KeyZ" => 0x002c,
        "KeyX" => 0x002d,
        "KeyC" => 0x002e,
        "KeyV" => 0x002f,
        "KeyB" => 0x0030,
        "KeyN" => 0x0031,
        "KeyM" => 0x0032,
        "Comma" => 0x0033,
        "Period" => 0x0034,
        "Slash" => 0x0035,
        "ShiftRight" => 0x0036,
        "NumpadMultiply" => 0x0037,
        "AltLeft" => 0x0038,
        "Space" => 0x0039,
        "CapsLock" => 0x003a,
        "F1" => 0x003b,
        "F2" => 0x003c,
        "F3" => 0x003d,
        "F4" => 0x003e,
        "F5" => 0x003f,
        "F6" => 0x0040,
        "F7" => 0x0041,
        "F8" => 0x0042,
        "F9" => 0x0043,
        "F10" => 0x0044,
        "Pause" => 0xe046,
        "ScrollLock" => 0x0046,
        "Numpad7" => 0x0047,
        "Numpad8" => 0x0048,
        "Numpad9" => 0x0049,
        "NumpadSubtract" => 0x004a,
        "Numpad4" => 0x004b,
        "Numpad5" => 0x004c,
        "Numpad6" => 0x004d,
        "NumpadAdd" => 0x004e,
        "Numpad1" => 0x004f,
        "Numpad2" => 0x0050,
        "Numpad3" => 0x0051,
        "Numpad0" => 0x0052,
        "NumpadDecimal" => 0x0053,
        "IntlBackslash" => 0x0056,
        "F11" => 0x0057,
        "F12" => 0x0058,
        "NumpadEqual" => 0x0059,
        "F13" => 0x0064,
        "F14" => 0x0065,
        "F15" => 0x0066,
        "F16" => 0x0067,
        "F17" => 0x0068,
        "F18" => 0x0069,
        "F19" => 0x006a,
        "F20" => 0x006b,
        "F21" => 0x006c,
        "F22" => 0x006d,
        "F23" => 0x006e,
        "KanaMode" => 0x0070,
        "Lang2" => 0x0071,
        "Lang1" => 0x0072,
        "IntlRo" => 0x0073,
        "F24" => 0x0076,
        "Convert" => 0x0079,
        "NonConvert" => 0x007b,
        "IntlYen" => 0x007d,
        "NumpadComma" => 0x007e,
        "MediaTrackPrevious" => 0xe010,
        "MediaTrackNext" => 0xe019,
        "NumpadEnter" => 0xe01c,
        "ControlRight" => 0xe01d,
        "LaunchApp2" => 0xe021,
        "MediaPlayPause" => 0xe022,
        "MediaStop" => 0xe024,
        "BrowserHome" => 0xe032,
        "NumpadDivide" => 0xe035,
        "PrintScreen" => 0xe037,
        "AltRight" => 0xe038,
        "NumLock" => 0xe045,
        "Home" => 0xe047,
        "ArrowUp" => 0xe048,
        "PageUp" => 0xe049,
        "ArrowLeft" => 0xe04b,
        "ArrowRight" => 0xe04d,
        "End" => 0xe04f,
        "ArrowDown" => 0xe050,
        "PageDown" => 0xe051,
        "Insert" => 0xe052,
        "Delete" => 0xe053,
        "ContextMenu" => 0xe05d,
        "Power" => 0xe05e,
        "BrowserSearch" => 0xe065,
        "BrowserFavorites" => 0xe066,
        "BrowserRefresh" => 0xe067,
        "BrowserStop" => 0xe068,
        "BrowserForward" => 0xe069,
        "BrowserBack" => 0xe06a,
        "LaunchApp1" => 0xe06b,
        "LaunchMail" => 0xe06c,
        "MediaSelect" => 0xe06d,
        "Lang4" => 0x0077,
        "Lang3" => 0x0078,
        "Undo" => 0xe008,
        "Paste" => 0xe00a,
        "Cut" => 0xe017,
        "Copy" => 0xe018,
        "AudioVolumeMute" => 0xe020,
        "Eject" => 0xe02c,
        "AudioVolumeDown" => 0xe02e,
        "AudioVolumeUp" => 0xe030,
        "Help" => 0xe03b,
        "MetaLeft" => 0xe05b,
        "MetaRight" => 0xe05c,
        "Sleep" => 0xe05f,
        "WakeUp" => 0xe063,
        _ => return None,
    })
}

fn key_event(code: u16, down: bool) -> FastPathInputEvent {
    let mut flags = KeyboardFlags::empty();
    if code & 0xe000 == 0xe000 { flags |= KeyboardFlags::EXTENDED; }
    if !down { flags |= KeyboardFlags::RELEASE; }
    FastPathInputEvent::KeyboardEvent(flags, (code & 0xff) as u8)
}

fn button_event(button: u8, down: bool, x: u16, y: u16) -> FastPathInputEvent {
    if button >= 3 {
        let mut flags = if button == 3 { PointerXFlags::BUTTON1 } else { PointerXFlags::BUTTON2 };
        if down { flags |= PointerXFlags::DOWN; }
        FastPathInputEvent::MouseEventEx(MouseXPdu { flags, x_position: x, y_position: y })
    } else {
        let mut flags = match button {
            0 => PointerFlags::LEFT_BUTTON,
            1 => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
            _ => PointerFlags::RIGHT_BUTTON,
        };
        if down { flags |= PointerFlags::DOWN; }
        FastPathInputEvent::MouseEvent(MousePdu { flags, number_of_wheel_rotation_units: 0, x_position: x, y_position: y })
    }
}

/// Per-viewer state; it must not be shared across connections. The bridge
/// must serialize `translate` and `release_all` with network writes. If a
/// write fails, close the session rather than continuing with divergent state.
#[derive(Default)]
pub struct RdpInputTranslator {
    pressed: Vec<u16>,
    buttons: Vec<u8>,
    position: (u16, u16),
    wheel_x: f64,
    wheel_y: f64,
}

impl RdpInputTranslator {
    /// The current framebuffer dimensions are required to reject out-of-range
    /// coordinates.
    pub fn translate(&mut self, input: &DesktopInputEvent, width: u16, height: u16) -> Result<Vec<FastPathInputEvent>, ProtoError> {
        if width == 0 || height == 0 || width > 8192 || height > 8192 || u32::from(width) * u32::from(height) > 16_777_216 {
            return Err(invalid());
        }
        let mut result = Vec::new();
        match input {
            DesktopInputEvent::Text { text } => {
                if text.is_empty() || text.len() > 128 || text.encode_utf16().count() > 32 || text.chars().any(char::is_control) { return Err(invalid()); }
                for unit in text.encode_utf16() {
                    result.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), unit));
                    result.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, unit));
                }
            }
            DesktopInputEvent::Key { code, down, .. } => {
                // Unknown platform-specific keys must not become an unrelated
                // key. Ignore both their press and release.
                if let Some(code) = scancode(code) {
                    if *down {
                        if !self.pressed.contains(&code) { self.pressed.push(code); }
                        result.push(key_event(code, true)); // repeated make is typematic
                    } else if let Some(index) = self.pressed.iter().position(|value| *value == code) {
                        self.pressed.remove(index);
                        result.push(key_event(code, false));
                    }
                }
            }
            DesktopInputEvent::Pointer { x, y } => {
                let (x, y) = point(*x, *y, width, height)?;
                self.position = (x, y);
                result.push(mouse(PointerFlags::MOVE, 0, x, y));
            }
            DesktopInputEvent::Button { button, down, x, y } => {
                let (x, y) = point(*x, *y, width, height)?;
                let button = u8::try_from(*button).ok().filter(|b| *b <= 4).ok_or_else(invalid)?;
                self.position = (x, y);
                if *down {
                    if !self.buttons.contains(&button) {
                        self.buttons.push(button);
                        result.push(button_event(button, true, x, y));
                    }
                } else if let Some(index) = self.buttons.iter().position(|value| *value == button) {
                    self.buttons.remove(index);
                    result.push(button_event(button, false, x, y));
                }
            }
            DesktopInputEvent::Scroll { x, y, delta_x, delta_y, delta_mode } => {
                let (x, y) = point(*x, *y, width, height)?;
                if !delta_x.is_finite() || !delta_y.is_finite() || *delta_mode > 2 { return Err(invalid()); }
                self.position = (x, y);
                let factor = match delta_mode { 0 => 1.2, 1 => 40.0, _ => 120.0 };
                // DOM's positive Y points down while RDP's wheel positive is up.
                // Cap a single event to the protocol's signed 9-bit range.
                self.wheel_x = (self.wheel_x + delta_x * factor).clamp(-256.0, 255.0);
                self.wheel_y = (self.wheel_y - delta_y * factor).clamp(-256.0, 255.0);
                for (flag, amount) in [(PointerFlags::HORIZONTAL_WHEEL, &mut self.wheel_x), (PointerFlags::VERTICAL_WHEEL, &mut self.wheel_y)] {
                    let units = amount.trunc() as i16;
                    *amount -= f64::from(units);
                    if units != 0 { result.push(mouse(flag, units, x, y)); }
                }
            }
        }
        Ok(result)
    }

    /// Release buttons and keys in reverse press order when focus is lost.
    pub fn release_all(&mut self) -> Vec<FastPathInputEvent> {
        let mut result = Vec::with_capacity(self.buttons.len() + self.pressed.len());
        for button in self.buttons.drain(..).rev() { result.push(button_event(button, false, self.position.0, self.position.1)); }
        for key in self.pressed.drain(..).rev() { result.push(key_event(key, false)); }
        self.wheel_x = 0.0;
        self.wheel_y = 0.0;
        result
    }
}

fn point(x: i64, y: i64, width: u16, height: u16) -> Result<(u16, u16), ProtoError> {
    if x < 0 || y < 0 || x >= i64::from(width) || y >= i64::from(height) { return Err(invalid()); }
    Ok((x as u16, y as u16))
}

fn mouse(flags: PointerFlags, units: i16, x: u16, y: u16) -> FastPathInputEvent {
    FastPathInputEvent::MouseEvent(MousePdu { flags, number_of_wheel_rotation_units: units, x_position: x, y_position: y })
}
fn invalid() -> ProtoError { ProtoError::Transport("Invalid RDP input event.".to_string()) }

#[cfg(test)]
mod tests {
    use super::*;

    /// Translate the JSON contract emitted by DesktopInput.
    fn translate(input: &mut RdpInputTranslator, value: &Value, width: u16, height: u16) -> Result<Vec<FastPathInputEvent>, ProtoError> {
        input.translate(&DesktopInputEvent::from_json(value).map_err(|_| invalid())?, width, height)
    }
    use serde_json::json;

    #[test]
    fn committed_text_uses_bounded_unicode_press_release_events() {
        let mut input = RdpInputTranslator::default();
        let output = translate(&mut input, &json!({"type":"text", "text":"A😀"}), 800, 600).unwrap();
        let mut expected = Vec::new();
        for unit in "A😀".encode_utf16() {
            expected.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), unit));
            expected.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, unit));
        }
        assert_eq!(output, expected);
        assert!(translate(&mut input, &json!({"type":"text", "text":"line\n"}), 800, 600).is_err());
        assert!(translate(&mut input, &json!({"type":"text", "text":"x".repeat(33)}), 800, 600).is_err());
        assert!(input.release_all().is_empty());
    }

    #[test]
    fn physical_keys_repeat_and_release_in_reverse_order() {
        let mut input = RdpInputTranslator::default();
        let shift = json!({"type":"key", "code":"ShiftLeft", "down":true});
        let letter = json!({"type":"key", "code":"KeyA", "down":true});
        assert_eq!(translate(&mut input, &shift, 800, 600).unwrap(), vec![key_event(0x2a, true)]);
        assert_eq!(translate(&mut input, &letter, 800, 600).unwrap(), vec![key_event(0x1e, true)]);
        assert_eq!(translate(&mut input, &letter, 800, 600).unwrap(), vec![key_event(0x1e, true)]);
        assert_eq!(input.release_all(), vec![key_event(0x1e, false), key_event(0x2a, false)]);
        assert!(input.release_all().is_empty());
        assert!(translate(&mut input, &json!({"type":"key", "code":"KeyA", "down":false}), 800, 600).unwrap().is_empty());
    }

    #[test]
    fn mouse_touch_wheel_and_invalid_coordinates_are_bounded() {
        let mut input = RdpInputTranslator::default();
        let down = json!({"type":"button", "button":0, "down":true, "x":20, "y":30});
        assert_eq!(translate(&mut input, &down, 800, 600).unwrap(), vec![button_event(0, true, 20, 30)]);
        assert!(translate(&mut input, &down, 800, 600).unwrap().is_empty());
        assert!(translate(&mut input, &json!({"type":"pointer", "x":800, "y":1}), 800, 600).is_err());
        assert_eq!(translate(&mut input, &json!({"type":"scroll", "x":20, "y":30, "deltaX":0, "deltaY":10000, "deltaMode":0}), 800, 600).unwrap(),
            vec![mouse(PointerFlags::VERTICAL_WHEEL, -256, 20, 30)]);
        assert_eq!(input.release_all(), vec![button_event(0, false, 20, 30)]);
    }

    #[test]
    fn extended_keys_and_extended_mouse_buttons_are_forwarded() {
        let mut input = RdpInputTranslator::default();
        assert_eq!(translate(&mut input, &json!({"type":"key", "code":"ArrowLeft", "down":true}), 50, 50).unwrap(), vec![key_event(0xe04b, true)]);
        assert_eq!(translate(&mut input, &json!({"type":"button", "button":4, "down":true, "x":49, "y":49}), 50, 50).unwrap(), vec![button_event(4, true, 49, 49)]);
        assert_eq!(input.release_all(), vec![button_event(4, false, 49, 49), key_event(0xe04b, false)]);
    }
}

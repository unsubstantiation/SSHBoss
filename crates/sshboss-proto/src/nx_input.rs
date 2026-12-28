//! Translation of browser desktop input events into NX-viewer input
//! operations for the private Xvfb display (executed via `xdotool` by the
//! platform layer). The viewer surface is fixed-size, so pointer
//! coordinates arrive in desktop space already; everything here is a
//! pure mapping and is unit-tested without an X server.

use sshboss_platform::nx_viewer_backends::NxInputOp;

use crate::kdrive_input::DesktopInputEvent;

/// Bounds one committed-text event (mirrors the KDrive input bounds so a
/// viewer cannot push unbounded text through either backend).
const MAX_TEXT_BYTES: usize = 4096;
const MAX_WHEEL_CLICKS: u32 = 10;

fn clamp_coord(value: i64) -> u32 {
    value.clamp(0, 65535) as u32
}

/// Maps a browser `KeyboardEvent.code` to the X keysym name `xdotool`
/// expects. Modifier *state* is carried by the modifier keys' own
/// down/up events, so letters stay lowercase here. `alt_graph` selects
/// the ISO Level3 shift keysym for the right Alt key (dead-key layouts).
fn keysym_for_code(code: &str, alt_graph: bool) -> Result<String, &'static str> {
    if code == "AltRight" {
        return Ok(if alt_graph { "ISO_Level3_Shift" } else { "Alt_R" }.to_string());
    }
    let sym: String = match code {
        "ShiftLeft" => "Shift_L".into(),
        "ShiftRight" => "Shift_R".into(),
        "ControlLeft" => "Control_L".into(),
        "ControlRight" => "Control_R".into(),
        "AltLeft" => "Alt_L".into(),
        "MetaLeft" => "Super_L".into(),
        "MetaRight" => "Super_R".into(),
        "Space" => "space".into(),
        "Enter" => "Return".into(),
        "NumpadEnter" => "KP_Enter".into(),
        "Tab" => "Tab".into(),
        "Backspace" => "BackSpace".into(),
        "Escape" => "Escape".into(),
        "Delete" => "Delete".into(),
        "Insert" => "Insert".into(),
        "Home" => "Home".into(),
        "End" => "End".into(),
        "PageUp" => "Prior".into(),
        "PageDown" => "Next".into(),
        "ArrowUp" => "Up".into(),
        "ArrowDown" => "Down".into(),
        "ArrowLeft" => "Left".into(),
        "ArrowRight" => "Right".into(),
        "CapsLock" => "Caps_Lock".into(),
        "NumLock" => "Num_Lock".into(),
        "ScrollLock" => "Scroll_Lock".into(),
        "PrintScreen" => "Print".into(),
        "Pause" => "Pause".into(),
        "Minus" => "minus".into(),
        "Equal" => "equal".into(),
        "BracketLeft" => "bracketleft".into(),
        "BracketRight" => "bracketright".into(),
        "Backslash" => "backslash".into(),
        "Semicolon" => "semicolon".into(),
        "Quote" => "apostrophe".into(),
        "Comma" => "comma".into(),
        "Period" => "period".into(),
        "Slash" => "slash".into(),
        "Backquote" => "grave".into(),
        "NumpadAdd" => "KP_Add".into(),
        "NumpadSubtract" => "KP_Subtract".into(),
        "NumpadMultiply" => "KP_Multiply".into(),
        "NumpadDivide" => "KP_Divide".into(),
        "NumpadDecimal" => "KP_Decimal".into(),
        "NumpadEqual" => "KP_Equal".into(),
        _ => {
            if let Some(letter) = code.strip_prefix("Key")
                .filter(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_uppercase())
            {
                letter.to_lowercase()
            } else if let Some(digit) = code.strip_prefix("Digit")
                .filter(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
            {
                digit.to_string()
            } else if let Some(digit) = code.strip_prefix("Numpad")
                .filter(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
            {
                format!("KP_{digit}")
            } else if code.starts_with('F')
                && code.len() >= 2
                && code[1..].bytes().all(|b| b.is_ascii_digit())
                && matches!(code[1..].parse::<u32>(), Ok(1..=12))
            {
                code.to_string()
            } else {
                return Err("Unsupported key for the NX viewer.");
            }
        }
    };
    Ok(sym)
}

fn wheel_ops(delta: f64, neg_button: u8, pos_button: u8, lines: bool) -> Vec<NxInputOp> {
    if delta == 0.0 || !delta.is_finite() {
        return Vec::new();
    }
    let raw = if lines { delta.abs().ceil() } else { (delta.abs() / 100.0).ceil() };
    let count = raw.clamp(1.0, MAX_WHEEL_CLICKS as f64) as u32;
    let button = if delta > 0.0 { pos_button } else { neg_button };
    (0..count).map(|_| NxInputOp::ButtonDown(button)).collect()
}

/// Translates one validated browser event into NX viewer operations.
/// Errors reject the whole event atomically (no partial injection).
pub fn nx_input_ops(event: &DesktopInputEvent) -> Result<Vec<NxInputOp>, &'static str> {
    match event {
        DesktopInputEvent::Text { text } => {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            if text.len() > MAX_TEXT_BYTES
                || text.bytes().any(|b| (b < 0x20 && !matches!(b, b'\n' | b'\t' | b'\r')) || b == 0x7f)
            {
                return Err("NX viewer text input is invalid or too large.");
            }
            Ok(vec![NxInputOp::Type(text.clone())])
        }
        DesktopInputEvent::Key { code, down, alt_graph } => {
            let keysym = keysym_for_code(code, *alt_graph)?;
            Ok(vec![if *down { NxInputOp::KeyDown(keysym) } else { NxInputOp::KeyUp(keysym) }])
        }
        DesktopInputEvent::Pointer { x, y } => Ok(vec![NxInputOp::Move { x: clamp_coord(*x), y: clamp_coord(*y) }]),
        DesktopInputEvent::Button { button, down, x, y } => {
            if !(1..=3).contains(button) {
                return Err("Invalid NX viewer button.");
            }
            Ok(vec![
                NxInputOp::Move { x: clamp_coord(*x), y: clamp_coord(*y) },
                if *down { NxInputOp::ButtonDown(*button as u8) } else { NxInputOp::ButtonUp(*button as u8) },
            ])
        }
        DesktopInputEvent::Scroll { x, y, delta_x, delta_y, delta_mode } => {
            let lines = *delta_mode == 1;
            let mut ops = vec![NxInputOp::Move { x: clamp_coord(*x), y: clamp_coord(*y) }];
            // DOM wheel: positive deltaY scrolls down (X button 5), positive
            // deltaX scrolls right (button 7); negatives are 4 and 6.
            ops.extend(wheel_ops(*delta_y, 4, 5, lines));
            ops.extend(wheel_ops(*delta_x, 6, 7, lines));
            Ok(ops)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_becomes_one_type_operation() {
        let ops = nx_input_ops(&DesktopInputEvent::Text { text: "héllo\n".into() }).unwrap();
        assert_eq!(ops, vec![NxInputOp::Type("héllo\n".into())]);
        assert!(nx_input_ops(&DesktopInputEvent::Text { text: String::new() }).unwrap().is_empty());
        assert!(nx_input_ops(&DesktopInputEvent::Text { text: "a\u{0}b".into() }).is_err());
        assert!(nx_input_ops(&DesktopInputEvent::Text { text: "x".repeat(MAX_TEXT_BYTES + 1) }).is_err());
    }

    #[test]
    fn keys_map_to_x_keysyms() {
        let key = |code: &str, down: bool| DesktopInputEvent::Key { code: code.into(), down, alt_graph: false };
        assert_eq!(nx_input_ops(&key("KeyA", true)).unwrap(), vec![NxInputOp::KeyDown("a".into())]);
        assert_eq!(nx_input_ops(&key("Digit3", false)).unwrap(), vec![NxInputOp::KeyUp("3".into())]);
        assert_eq!(nx_input_ops(&key("Enter", true)).unwrap(), vec![NxInputOp::KeyDown("Return".into())]);
        assert_eq!(nx_input_ops(&key("ArrowLeft", true)).unwrap(), vec![NxInputOp::KeyDown("Left".into())]);
        assert_eq!(nx_input_ops(&key("ShiftLeft", true)).unwrap(), vec![NxInputOp::KeyDown("Shift_L".into())]);
        assert_eq!(nx_input_ops(&key("F12", true)).unwrap(), vec![NxInputOp::KeyDown("F12".into())]);
        assert_eq!(nx_input_ops(&key("Numpad7", true)).unwrap(), vec![NxInputOp::KeyDown("KP_7".into())]);
        assert_eq!(nx_input_ops(&key("PageDown", true)).unwrap(), vec![NxInputOp::KeyDown("Next".into())]);
        let altgr = DesktopInputEvent::Key { code: "AltRight".into(), down: true, alt_graph: true };
        assert_eq!(nx_input_ops(&altgr).unwrap(), vec![NxInputOp::KeyDown("ISO_Level3_Shift".into())]);
        assert!(nx_input_ops(&key("HyperL", true)).is_err());
        assert!(nx_input_ops(&key("F13", true)).is_err());
    }

    #[test]
    fn pointer_button_and_scroll_map_in_order() {
        let ops = nx_input_ops(&DesktopInputEvent::Button { button: 3, down: true, x: -5, y: 70000 }).unwrap();
        assert_eq!(ops, vec![NxInputOp::Move { x: 0, y: 65535 }, NxInputOp::ButtonDown(3)]);
        assert!(nx_input_ops(&DesktopInputEvent::Button { button: 4, down: true, x: 0, y: 0 }).is_err());
        let ops = nx_input_ops(&DesktopInputEvent::Scroll { x: 1, y: 2, delta_x: 0.0, delta_y: 250.0, delta_mode: 0 }).unwrap();
        assert_eq!(ops, vec![
            NxInputOp::Move { x: 1, y: 2 },
            NxInputOp::ButtonDown(5),
            NxInputOp::ButtonDown(5),
            NxInputOp::ButtonDown(5),
        ]);
        let ops = nx_input_ops(&DesktopInputEvent::Scroll { x: 0, y: 0, delta_x: -2.0, delta_y: 0.0, delta_mode: 1 }).unwrap();
        assert_eq!(ops, vec![
            NxInputOp::Move { x: 0, y: 0 },
            NxInputOp::ButtonDown(6),
            NxInputOp::ButtonDown(6),
        ]);
    }
}

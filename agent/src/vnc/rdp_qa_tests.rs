//! QA tests for VEZHA-26 R1 (independent reviewer, run8-r1-qa): gaps the mutation round found in the
//! developer's tests. A child module of `rdp` (included with `#[path]`), so it sees the private items.
//! The expected values below were written from the PS/2 set-1 scancode table and the MDN
//! `MouseEvent.button` values, NOT copied from the code under test.

use super::*;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};

fn state() -> InputState {
    InputState {
        db: Database::new(),
        width: 100,
        height: 50,
    }
}

fn events(a: InputAction) -> Vec<FastPathInputEvent> {
    match a {
        InputAction::Events(ev) => ev,
        _ => panic!("expected events"),
    }
}

/// (DOM code, extended flag, PS/2 set-1 make code), from the standard table.
fn golden_scancodes() -> Vec<(String, bool, u8)> {
    let mut v: Vec<(String, bool, u8)> = Vec::new();
    let mut add = |c: &str, e: bool, s: u8| v.push((c.to_owned(), e, s));
    add("Escape", false, 0x01);
    for (i, d) in "1234567890".chars().enumerate() {
        add(&format!("Digit{d}"), false, 0x02 + i as u8);
    }
    add("Minus", false, 0x0C);
    add("Equal", false, 0x0D);
    add("Backspace", false, 0x0E);
    add("Tab", false, 0x0F);
    for (i, c) in "QWERTYUIOP".chars().enumerate() {
        add(&format!("Key{c}"), false, 0x10 + i as u8);
    }
    add("BracketLeft", false, 0x1A);
    add("BracketRight", false, 0x1B);
    add("Enter", false, 0x1C);
    add("ControlLeft", false, 0x1D);
    for (i, c) in "ASDFGHJKL".chars().enumerate() {
        add(&format!("Key{c}"), false, 0x1E + i as u8);
    }
    add("Semicolon", false, 0x27);
    add("Quote", false, 0x28);
    add("Backquote", false, 0x29);
    add("ShiftLeft", false, 0x2A);
    add("Backslash", false, 0x2B);
    for (i, c) in "ZXCVBNM".chars().enumerate() {
        add(&format!("Key{c}"), false, 0x2C + i as u8);
    }
    add("Comma", false, 0x33);
    add("Period", false, 0x34);
    add("Slash", false, 0x35);
    add("ShiftRight", false, 0x36);
    add("NumpadMultiply", false, 0x37);
    add("AltLeft", false, 0x38);
    add("Space", false, 0x39);
    add("CapsLock", false, 0x3A);
    for i in 1..=10u8 {
        add(&format!("F{i}"), false, 0x3A + i);
    }
    add("NumLock", false, 0x45);
    add("ScrollLock", false, 0x46);
    add("Numpad7", false, 0x47);
    add("Numpad8", false, 0x48);
    add("Numpad9", false, 0x49);
    add("NumpadSubtract", false, 0x4A);
    add("Numpad4", false, 0x4B);
    add("Numpad5", false, 0x4C);
    add("Numpad6", false, 0x4D);
    add("NumpadAdd", false, 0x4E);
    add("Numpad1", false, 0x4F);
    add("Numpad2", false, 0x50);
    add("Numpad3", false, 0x51);
    add("Numpad0", false, 0x52);
    add("NumpadDecimal", false, 0x53);
    add("IntlBackslash", false, 0x56);
    add("F11", false, 0x57);
    add("F12", false, 0x58);
    // E0-prefixed
    add("NumpadEnter", true, 0x1C);
    add("ControlRight", true, 0x1D);
    add("NumpadDivide", true, 0x35);
    add("PrintScreen", true, 0x37);
    add("AltRight", true, 0x38);
    add("Home", true, 0x47);
    add("ArrowUp", true, 0x48);
    add("PageUp", true, 0x49);
    add("ArrowLeft", true, 0x4B);
    add("ArrowRight", true, 0x4D);
    add("End", true, 0x4F);
    add("ArrowDown", true, 0x50);
    add("PageDown", true, 0x51);
    add("Insert", true, 0x52);
    add("Delete", true, 0x53);
    add("MetaLeft", true, 0x5B);
    add("MetaRight", true, 0x5C);
    add("ContextMenu", true, 0x5D);
    v
}

#[test]
fn qa_every_dom_key_maps_to_its_ps2_set1_scancode() {
    let table = golden_scancodes();
    assert_eq!(table.len(), 104, "the golden table itself");
    for (code, ext, sc) in &table {
        assert_eq!(
            scancode_for(code),
            Some(Scancode::from_u8(*ext, *sc)),
            "DOM code {code}"
        );
    }
    // No two DOM codes share a (extended, code) pair.
    let mut seen = std::collections::HashSet::new();
    for (code, ext, sc) in &table {
        assert!(seen.insert((*ext, *sc)), "duplicate scancode for {code}");
    }
    // Unknown or empty codes are not mapped (they fall back to the Unicode path).
    for code in ["", "keya", "KeyAA", "Unidentified", "F13", "Pause"] {
        assert_eq!(scancode_for(code), None, "{code}");
    }
}

#[test]
fn qa_mouse_buttons_follow_the_mdn_button_values() {
    // MouseEvent.button: 0 left, 1 middle, 2 right.
    for (button, want) in [
        (0u8, PointerFlags::LEFT_BUTTON),
        (1, PointerFlags::MIDDLE_BUTTON_OR_WHEEL),
        (2, PointerFlags::RIGHT_BUTTON),
    ] {
        let mut st = state();
        let msg = format!(r#"{{"type":"mousedown","x":3,"y":4,"button":{button}}}"#);
        let ev = events(st.handle(msg.as_bytes()));
        assert_eq!(ev.len(), 2, "move, then press (button {button}): {ev:?}");
        match &ev[1] {
            FastPathInputEvent::MouseEvent(MousePdu { flags, .. }) => {
                assert!(
                    flags.contains(PointerFlags::DOWN) && flags.contains(want),
                    "button {button}: {flags:?}"
                );
                assert!(
                    !flags.contains(PointerFlags::LEFT_BUTTON) || button == 0,
                    "button {button} must not be reported as the left button: {flags:?}"
                );
            }
            other => panic!("not a mouse event: {other:?}"),
        }
    }
}

#[test]
fn qa_the_jpeg_quality_given_to_encode_jpeg_is_used() {
    // The developer's frame test only checks the envelope and the size; a hard-coded quality passed it.
    let image = DecodedImage::new(PixelFormat::RgbA32, 64, 48);
    let mut rgb = Vec::new();
    let low = encode_jpeg(&image, 10, &mut rgb).expect("jpeg");
    let high = encode_jpeg(&image, 95, &mut rgb).expect("jpeg");
    assert_ne!(
        low, high,
        "quality 10 and 95 must give different JPEGs (the quantisation tables differ)"
    );
}

#[test]
fn qa_the_password_is_never_trimmed_or_altered() {
    let l = parse_login(br#"{"type":"rdp_login","username":" u ","password":"  pw \t"}"#)
        .expect("login");
    assert_eq!(l.username, "u", "the user name is trimmed");
    assert_eq!(
        l.password, "  pw \t",
        "the password is passed on byte for byte"
    );
}

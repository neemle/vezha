use enigo::{Enigo, Mouse, Keyboard, Settings, Coordinate, Button, Direction, Key};
use serde::Deserialize;

#[derive(Deserialize)]
struct InputEvent {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default)]
    x: i32,
    #[serde(default)]
    y: i32,
    #[serde(default)]
    button: u8,
    #[serde(default)]
    key: String,
}

pub fn inject_input(data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let event: InputEvent = serde_json::from_slice(data)?;
    let mut enigo = Enigo::new(&Settings::default())?;

    match event.event_type.as_str() {
        "mousemove" => {
            enigo.move_mouse(event.x, event.y, Coordinate::Abs)?;
        }
        "mousedown" => {
            let button = match event.button {
                2 => Button::Right,
                1 => Button::Middle,
                _ => Button::Left,
            };
            enigo.button(button, Direction::Press)?;
        }
        "mouseup" => {
            let button = match event.button {
                2 => Button::Right,
                1 => Button::Middle,
                _ => Button::Left,
            };
            enigo.button(button, Direction::Release)?;
        }
        "keydown" => {
            if let Some(key) = map_key(&event.key) {
                enigo.key(key, Direction::Press)?;
            }
        }
        "keyup" => {
            if let Some(key) = map_key(&event.key) {
                enigo.key(key, Direction::Release)?;
            }
        }
        _ => {}
    }

    Ok(())
}

fn map_key(key_name: &str) -> Option<Key> {
    // Map common DOM key names to enigo Key enum
    match key_name {
        "Enter" => Some(Key::Return),
        "Backspace" => Some(Key::Backspace),
        "Tab" => Some(Key::Tab),
        "Escape" => Some(Key::Escape),
        " " | "Space" => Some(Key::Space),
        "ArrowUp" => Some(Key::UpArrow),
        "ArrowDown" => Some(Key::DownArrow),
        "ArrowLeft" => Some(Key::LeftArrow),
        "ArrowRight" => Some(Key::RightArrow),
        "Delete" => Some(Key::Delete),
        "Home" => Some(Key::Home),
        "End" => Some(Key::End),
        "PageUp" => Some(Key::PageUp),
        "PageDown" => Some(Key::PageDown),
        "Shift" | "ShiftLeft" | "ShiftRight" => Some(Key::Shift),
        "Control" | "ControlLeft" | "ControlRight" => Some(Key::Control),
        "Alt" | "AltLeft" | "AltRight" => Some(Key::Alt),
        "Meta" | "MetaLeft" | "MetaRight" => Some(Key::Meta),
        "CapsLock" => Some(Key::CapsLock),
        "F1" => Some(Key::F1),
        "F2" => Some(Key::F2),
        "F3" => Some(Key::F3),
        "F4" => Some(Key::F4),
        "F5" => Some(Key::F5),
        "F6" => Some(Key::F6),
        "F7" => Some(Key::F7),
        "F8" => Some(Key::F8),
        "F9" => Some(Key::F9),
        "F10" => Some(Key::F10),
        "F11" => Some(Key::F11),
        "F12" => Some(Key::F12),
        s if s.len() == 1 => {
            let c = s.chars().next().unwrap();
            Some(Key::Unicode(c))
        }
        _ => None,
    }
}

//! Keyboard and pointer model: keys, low-level events and agent-friendly commands.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::coords::Point;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ButtonState {
    Down,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PointerButton {
    Left,
    Middle,
    Right,
    Back,
    Forward,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
}

impl PointerButton {
    /// Wheel "buttons" are momentary: `Down` scrolls one notch, `Up` is a no-op.
    pub fn is_wheel(self) -> bool {
        matches!(
            self,
            PointerButton::WheelUp
                | PointerButton::WheelDown
                | PointerButton::WheelLeft
                | PointerButton::WheelRight
        )
    }
}

/// A physical key. Printable characters use [`Key::Char`]; everything else is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Enter,
    Tab,
    Space,
    Backspace,
    Delete,
    Insert,
    Escape,
    Home,
    End,
    PageUp,
    PageDown,
    ArrowLeft,
    ArrowRight,
    ArrowUp,
    ArrowDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    ShiftLeft,
    ShiftRight,
    ControlLeft,
    ControlRight,
    AltLeft,
    AltRight,
    /// Command on macOS, Windows key elsewhere.
    MetaLeft,
    MetaRight,
    CapsLock,
    NumLock,
    ScrollLock,
    PrintScreen,
    Pause,
    ContextMenu,
    Char(char),
}

impl Key {
    pub fn is_modifier(self) -> bool {
        matches!(
            self,
            Key::ShiftLeft
                | Key::ShiftRight
                | Key::ControlLeft
                | Key::ControlRight
                | Key::AltLeft
                | Key::AltRight
                | Key::MetaLeft
                | Key::MetaRight
        )
    }

    pub fn as_char(self) -> Option<char> {
        match self {
            Key::Char(c) => Some(c),
            _ => None,
        }
    }

    fn named(&self) -> Option<&'static str> {
        Some(match self {
            Key::Enter => "enter",
            Key::Tab => "tab",
            Key::Space => "space",
            Key::Backspace => "backspace",
            Key::Delete => "delete",
            Key::Insert => "insert",
            Key::Escape => "escape",
            Key::Home => "home",
            Key::End => "end",
            Key::PageUp => "page_up",
            Key::PageDown => "page_down",
            Key::ArrowLeft => "left",
            Key::ArrowRight => "right",
            Key::ArrowUp => "up",
            Key::ArrowDown => "down",
            Key::F1 => "f1",
            Key::F2 => "f2",
            Key::F3 => "f3",
            Key::F4 => "f4",
            Key::F5 => "f5",
            Key::F6 => "f6",
            Key::F7 => "f7",
            Key::F8 => "f8",
            Key::F9 => "f9",
            Key::F10 => "f10",
            Key::F11 => "f11",
            Key::F12 => "f12",
            Key::ShiftLeft => "shift",
            Key::ShiftRight => "right_shift",
            Key::ControlLeft => "ctrl",
            Key::ControlRight => "right_ctrl",
            Key::AltLeft => "alt",
            Key::AltRight => "altgr",
            Key::MetaLeft => "meta",
            Key::MetaRight => "right_meta",
            Key::CapsLock => "caps_lock",
            Key::NumLock => "num_lock",
            Key::ScrollLock => "scroll_lock",
            Key::PrintScreen => "print_screen",
            Key::Pause => "pause",
            Key::ContextMenu => "menu",
            Key::Char(_) => return None,
        })
    }

    fn from_named(normalized: &str) -> Option<Key> {
        Some(match normalized {
            "enter" | "return" | "cr" => Key::Enter,
            "tab" => Key::Tab,
            "space" | "spacebar" => Key::Space,
            "backspace" => Key::Backspace,
            "delete" | "del" => Key::Delete,
            "insert" | "ins" => Key::Insert,
            "escape" | "esc" => Key::Escape,
            "home" => Key::Home,
            "end" => Key::End,
            "pageup" | "pgup" | "prior" => Key::PageUp,
            "pagedown" | "pgdn" | "next" => Key::PageDown,
            "left" | "arrowleft" => Key::ArrowLeft,
            "right" | "arrowright" => Key::ArrowRight,
            "up" | "arrowup" => Key::ArrowUp,
            "down" | "arrowdown" => Key::ArrowDown,
            "f1" => Key::F1,
            "f2" => Key::F2,
            "f3" => Key::F3,
            "f4" => Key::F4,
            "f5" => Key::F5,
            "f6" => Key::F6,
            "f7" => Key::F7,
            "f8" => Key::F8,
            "f9" => Key::F9,
            "f10" => Key::F10,
            "f11" => Key::F11,
            "f12" => Key::F12,
            "shift" | "leftshift" | "shiftleft" | "lshift" => Key::ShiftLeft,
            "rightshift" | "shiftright" | "rshift" => Key::ShiftRight,
            "ctrl" | "control" | "leftctrl" | "ctrlleft" | "lctrl" | "leftcontrol"
            | "controlleft" => Key::ControlLeft,
            "rightctrl" | "ctrlright" | "rctrl" | "rightcontrol" | "controlright" => {
                Key::ControlRight
            }
            "alt" | "option" | "leftalt" | "altleft" | "lalt" | "leftoption" | "optionleft" => {
                Key::AltLeft
            }
            "altgr" | "rightalt" | "altright" | "ralt" | "rightoption" | "optionright" => {
                Key::AltRight
            }
            "meta" | "cmd" | "command" | "super" | "win" | "windows" | "leftmeta" | "metaleft"
            | "lmeta" | "superl" | "leftcmd" | "leftcommand" | "leftsuper" | "leftwin" => {
                Key::MetaLeft
            }
            "rightmeta" | "metaright" | "rmeta" | "superr" | "rightcmd" | "rightcommand"
            | "rightsuper" | "rightwin" => Key::MetaRight,
            "capslock" | "caps" => Key::CapsLock,
            "numlock" => Key::NumLock,
            "scrolllock" => Key::ScrollLock,
            "printscreen" | "prtsc" | "prtscr" | "print" => Key::PrintScreen,
            "pause" | "break" => Key::Pause,
            "menu" | "contextmenu" | "apps" => Key::ContextMenu,
            _ => return None,
        })
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.named() {
            Some(name) => f.write_str(name),
            None => match self {
                Key::Char(' ') => f.write_str("space"),
                Key::Char(c) => write!(f, "{c}"),
                _ => f.write_str("?"),
            },
        }
    }
}

impl FromStr for Key {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let normalized: String = trimmed
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | ' '))
            .collect::<String>()
            .to_lowercase();
        if let Some(key) = Key::from_named(&normalized) {
            return Ok(key);
        }
        let mut chars = trimmed.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) if !c.is_control() => Ok(Key::Char(c)),
            _ => Err(Error::InvalidArgument(format!(
                "unknown key {s:?}; use a single character or a name such as enter, tab, escape, left, f5, shift, ctrl, alt, meta"
            ))),
        }
    }
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Key {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Key".into()
    }

    fn json_schema(generator: &mut schemars::generate::SchemaGenerator) -> schemars::Schema {
        let mut schema = <String>::json_schema(generator);
        schema.insert(
            "description".into(),
            serde_json::json!(
                "A single character (\"a\", \"é\") or a key name: enter, tab, space, backspace, delete, insert, escape, home, end, page_up, page_down, left, right, up, down, f1-f12, shift, right_shift, ctrl, right_ctrl, alt, altgr, meta (cmd/win), caps_lock, num_lock, scroll_lock, print_screen, pause, menu."
            ),
        );
        schema
    }
}

/// The lowest-level input a backend receives, in frame pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputEvent {
    Move {
        x: i32,
        y: i32,
    },
    Button {
        button: PointerButton,
        state: ButtonState,
    },
    /// Notches of wheel movement; positive scrolls right / down.
    Wheel {
        horizontal: i32,
        vertical: i32,
    },
    Key {
        key: Key,
        state: ButtonState,
    },
}

/// Which pixel space the coordinates in a [`Command`] refer to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoordSpace {
    /// The remote display's native resolution.
    #[default]
    Frame,
    /// The last image returned by `screenshot` for this session (after `max_width` scaling and `crop`).
    Image,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InputOptions {
    #[serde(default)]
    pub coord_space: CoordSpace,
    /// After sending, wait until the screen stops changing for this many milliseconds.
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
}

const MAX_WHEEL_NOTCHES: i32 = 50;
const MAX_STEPS: u8 = 60;
const MAX_WAIT_MS: u64 = 60_000;

/// A high-level, agent-facing input instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Command {
    Move {
        x: i32,
        y: i32,
    },
    Button {
        button: PointerButton,
        state: ButtonState,
    },
    Click {
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
        #[serde(default)]
        button: Option<PointerButton>,
        /// 1, 2 (double) or 3 (triple) clicks.
        #[serde(default)]
        count: Option<u8>,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        #[serde(default)]
        button: Option<PointerButton>,
        #[serde(default)]
        steps: Option<u8>,
    },
    Wheel {
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
        #[serde(default)]
        horizontal: i32,
        #[serde(default)]
        vertical: i32,
    },
    KeyDown {
        key: Key,
    },
    KeyUp {
        key: Key,
    },
    Press {
        key: Key,
    },
    /// Holds every key, then releases them in reverse order (Ctrl+Shift+T, Cmd+Q, ...).
    Hotkey {
        keys: Vec<Key>,
    },
    /// Types text character by character (`\n` → enter, `\t` → tab).
    Type {
        text: String,
    },
    Wait {
        ms: u64,
    },
}

/// One step produced by expanding a [`Command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Event(InputEvent),
    Sleep(Duration),
}

impl Command {
    /// Rewrites every coordinate with `map`. Used to lift image-space
    /// coordinates back into frame pixels.
    pub fn mapped(&self, map: impl Fn(i32, i32) -> Point) -> Command {
        let x = |v: i32| map(v, 0).x;
        let y = |v: i32| map(0, v).y;
        match self {
            Command::Move { x: mx, y: my } => Command::Move {
                x: x(*mx),
                y: y(*my),
            },
            Command::Click {
                x: cx,
                y: cy,
                button,
                count,
            } => Command::Click {
                x: cx.map(x),
                y: cy.map(y),
                button: *button,
                count: *count,
            },
            Command::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                steps,
            } => Command::Drag {
                from_x: x(*from_x),
                from_y: y(*from_y),
                to_x: x(*to_x),
                to_y: y(*to_y),
                button: *button,
                steps: *steps,
            },
            Command::Wheel {
                x: wx,
                y: wy,
                horizontal,
                vertical,
            } => Command::Wheel {
                x: wx.map(x),
                y: wy.map(y),
                horizontal: *horizontal,
                vertical: *vertical,
            },
            other => other.clone(),
        }
    }

    /// Expands the command into events relative to the current pointer position.
    /// Returns the new pointer position.
    pub fn expand(&self, pointer: Point, out: &mut Vec<Action>) -> Point {
        let mut pos = pointer;
        let key = |key: Key, state: ButtonState| Action::Event(InputEvent::Key { key, state });
        let button = |button: PointerButton, state: ButtonState| {
            Action::Event(InputEvent::Button { button, state })
        };
        match self {
            Command::Move { x, y } => {
                move_to(&mut pos, Some(*x), Some(*y), out);
            }
            Command::Button { button: b, state } => out.push(button(*b, *state)),
            Command::Click {
                x,
                y,
                button: b,
                count,
            } => {
                move_to(&mut pos, *x, *y, out);
                let b = b.unwrap_or(PointerButton::Left);
                for _ in 0..count.unwrap_or(1).clamp(1, 3) {
                    out.push(button(b, ButtonState::Down));
                    out.push(Action::Sleep(Duration::from_millis(40)));
                    out.push(button(b, ButtonState::Up));
                    out.push(Action::Sleep(Duration::from_millis(60)));
                }
            }
            Command::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button: b,
                steps,
            } => {
                move_to(&mut pos, Some(*from_x), Some(*from_y), out);
                let b = b.unwrap_or(PointerButton::Left);
                out.push(button(b, ButtonState::Down));
                let steps = steps.unwrap_or(12).clamp(1, MAX_STEPS);
                for i in 1..=u32::from(steps) {
                    let t = f64::from(i) / f64::from(steps);
                    let lerp =
                        |a: i32, z: i32| (a as f64 + (z as f64 - a as f64) * t).round() as i32;
                    pos = Point {
                        x: lerp(*from_x, *to_x),
                        y: lerp(*from_y, *to_y),
                    };
                    out.push(Action::Event(InputEvent::Move { x: pos.x, y: pos.y }));
                    out.push(Action::Sleep(Duration::from_millis(15)));
                }
                out.push(button(b, ButtonState::Up));
            }
            Command::Wheel {
                x,
                y,
                horizontal,
                vertical,
            } => {
                move_to(&mut pos, *x, *y, out);
                let (h, v) = (
                    (*horizontal).clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES),
                    (*vertical).clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES),
                );
                if h != 0 || v != 0 {
                    out.push(Action::Event(InputEvent::Wheel {
                        horizontal: h,
                        vertical: v,
                    }));
                }
            }
            Command::KeyDown { key: k } => out.push(key(*k, ButtonState::Down)),
            Command::KeyUp { key: k } => out.push(key(*k, ButtonState::Up)),
            Command::Press { key: k } => {
                out.push(key(*k, ButtonState::Down));
                out.push(Action::Sleep(Duration::from_millis(20)));
                out.push(key(*k, ButtonState::Up));
            }
            Command::Hotkey { keys } => {
                for (i, k) in keys.iter().enumerate() {
                    out.push(key(*k, ButtonState::Down));
                    if i + 1 < keys.len() {
                        out.push(Action::Sleep(Duration::from_millis(15)));
                    }
                }
                for k in keys.iter().rev() {
                    out.push(key(*k, ButtonState::Up));
                }
            }
            Command::Type { text } => {
                for event in text_to_key_events(text) {
                    out.push(Action::Event(event));
                }
            }
            Command::Wait { ms } => {
                out.push(Action::Sleep(Duration::from_millis((*ms).min(MAX_WAIT_MS))))
            }
        }
        pos
    }
}

fn move_to(pos: &mut Point, x: Option<i32>, y: Option<i32>, out: &mut Vec<Action>) {
    let next = Point {
        x: x.unwrap_or(pos.x),
        y: y.unwrap_or(pos.y),
    };
    if next != *pos {
        out.push(Action::Event(InputEvent::Move {
            x: next.x,
            y: next.y,
        }));
    }
    *pos = next;
}

/// Expands text into key presses, mapping control characters to the matching key.
pub fn text_to_key_events(text: &str) -> Vec<InputEvent> {
    text.chars()
        .filter(|c| !matches!(c, '\r'))
        .flat_map(|c| {
            let key = match c {
                '\n' => Key::Enter,
                '\t' => Key::Tab,
                '\x7f' => Key::Backspace,
                ' ' => Key::Space,
                _ => Key::Char(c),
            };
            [
                InputEvent::Key {
                    key,
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key,
                    state: ButtonState::Up,
                },
            ]
        })
        .collect()
}

/// Tracks which keys and buttons are currently held, so a session can release them.
#[derive(Debug, Default)]
pub struct PressedState {
    keys: HashSet<Key>,
    buttons: HashSet<PointerButton>,
}

impl PressedState {
    pub fn track(&mut self, event: &InputEvent) {
        match *event {
            InputEvent::Button { button, state } => match state {
                ButtonState::Down if !button.is_wheel() => {
                    self.buttons.insert(button);
                }
                ButtonState::Up => {
                    self.buttons.remove(&button);
                }
                ButtonState::Down => {}
            },
            InputEvent::Key { key, state } => match state {
                ButtonState::Down => {
                    self.keys.insert(key);
                }
                ButtonState::Up => {
                    self.keys.remove(&key);
                }
            },
            InputEvent::Move { .. } | InputEvent::Wheel { .. } => {}
        }
    }

    pub fn is_down(&self, key: Key) -> bool {
        self.keys.contains(&key)
    }

    /// `true` while Ctrl, Alt or Meta is held; text typed then must go through
    /// physical key codes rather than Unicode input, or shortcuts would not fire.
    pub fn shortcut_modifier_held(&self) -> bool {
        self.keys.iter().any(|k| {
            matches!(
                k,
                Key::ControlLeft
                    | Key::ControlRight
                    | Key::AltLeft
                    | Key::AltRight
                    | Key::MetaLeft
                    | Key::MetaRight
            )
        })
    }

    pub fn shift_held(&self) -> bool {
        self.keys
            .iter()
            .any(|k| matches!(k, Key::ShiftLeft | Key::ShiftRight))
    }

    /// Up-events for everything currently held. The state is left unchanged.
    pub fn release_events(&self) -> Vec<InputEvent> {
        self.keys
            .iter()
            .map(|key| InputEvent::Key {
                key: *key,
                state: ButtonState::Up,
            })
            .chain(self.buttons.iter().map(|button| InputEvent::Button {
                button: *button,
                state: ButtonState::Up,
            }))
            .collect()
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.buttons.clear();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    fn events(commands: &[Command]) -> Vec<InputEvent> {
        let mut pos = Point::default();
        let mut out = Vec::new();
        for c in commands {
            pos = c.expand(pos, &mut out);
        }
        out.into_iter()
            .filter_map(|a| match a {
                Action::Event(e) => Some(e),
                Action::Sleep(_) => None,
            })
            .collect()
    }

    #[test]
    fn key_names_round_trip() {
        for name in [
            "enter",
            "Return",
            "page-up",
            "ctrl",
            "control",
            "CMD",
            "altgr",
            "F5",
            "left",
            "print_screen",
        ] {
            let key: Key = name.parse().expect("parses");
            assert_eq!(
                key.to_string().parse::<Key>().expect("reparses"),
                key,
                "{name}"
            );
        }
        assert_eq!("a".parse::<Key>().unwrap(), Key::Char('a'));
        assert_eq!("É".parse::<Key>().unwrap(), Key::Char('É'));
        assert!("".parse::<Key>().is_err());
        assert!("nope".parse::<Key>().is_err());
    }

    #[test]
    fn click_moves_then_presses_at_position() {
        let ev = events(&[Command::Click {
            x: Some(10),
            y: Some(20),
            button: None,
            count: Some(2),
        }]);
        assert_eq!(ev[0], InputEvent::Move { x: 10, y: 20 });
        assert_eq!(
            ev[1],
            InputEvent::Button {
                button: PointerButton::Left,
                state: ButtonState::Down
            }
        );
        assert!(
            ev.iter()
                .filter(|e| matches!(
                    e,
                    InputEvent::Button {
                        state: ButtonState::Down,
                        ..
                    }
                ))
                .count()
                == 2
        );
    }

    #[test]
    fn hotkey_presses_in_order_and_releases_in_reverse() {
        let keys = ["ctrl", "shift", "t"]
            .map(|k| k.parse().expect("key"))
            .to_vec();
        let ev = events(&[Command::Hotkey { keys }]);
        let downs: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                InputEvent::Key {
                    key,
                    state: ButtonState::Down,
                } => Some(*key),
                _ => None,
            })
            .collect();
        let ups: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                InputEvent::Key {
                    key,
                    state: ButtonState::Up,
                } => Some(*key),
                _ => None,
            })
            .collect();
        assert_eq!(downs, [Key::ControlLeft, Key::ShiftLeft, Key::Char('t')]);
        assert_eq!(ups, [Key::Char('t'), Key::ShiftLeft, Key::ControlLeft]);
    }

    #[test]
    fn typing_text_maps_control_characters() {
        let ev = events(&[Command::Type {
            text: "a\n\tb".into(),
        }]);
        let keys: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                InputEvent::Key {
                    key,
                    state: ButtonState::Down,
                } => Some(*key),
                _ => None,
            })
            .collect();
        assert_eq!(keys, [Key::Char('a'), Key::Enter, Key::Tab, Key::Char('b')]);
    }

    #[test]
    fn drag_interpolates_between_end_points() {
        let ev = events(&[Command::Drag {
            from_x: 0,
            from_y: 0,
            to_x: 100,
            to_y: 50,
            button: None,
            steps: Some(5),
        }]);
        let moves: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                InputEvent::Move { x, y } => Some((*x, *y)),
                _ => None,
            })
            .collect();
        // The pointer already rests on the start point, so no move is sent for it.
        assert_eq!(moves.first(), Some(&(20, 10)));
        assert_eq!(moves.last(), Some(&(100, 50)));
        assert_eq!(moves.len(), 5);
    }

    #[test]
    fn pressed_state_tracks_and_releases() {
        let mut state = PressedState::default();
        state.track(&InputEvent::Key {
            key: Key::ControlLeft,
            state: ButtonState::Down,
        });
        state.track(&InputEvent::Button {
            button: PointerButton::Left,
            state: ButtonState::Down,
        });
        state.track(&InputEvent::Button {
            button: PointerButton::WheelUp,
            state: ButtonState::Down,
        });
        assert!(state.shortcut_modifier_held());
        assert_eq!(state.release_events().len(), 2);
        state.track(&InputEvent::Key {
            key: Key::ControlLeft,
            state: ButtonState::Up,
        });
        assert!(!state.shortcut_modifier_held());
    }

    #[test]
    fn commands_parse_from_agent_json() {
        let cmd: Command = serde_json::from_str(r#"{"type":"click","x":3,"y":4}"#).expect("json");
        assert_eq!(
            cmd,
            Command::Click {
                x: Some(3),
                y: Some(4),
                button: None,
                count: None
            }
        );
        let cmd: Command =
            serde_json::from_str(r#"{"type":"hotkey","keys":["meta","shift","4"]}"#).expect("json");
        assert_eq!(
            cmd,
            Command::Hotkey {
                keys: vec![Key::MetaLeft, Key::ShiftLeft, Key::Char('4')]
            }
        );
        let cmd: Command = serde_json::from_str(r#"{"type":"type","text":"hi"}"#).expect("json");
        assert_eq!(cmd, Command::Type { text: "hi".into() });
    }
}

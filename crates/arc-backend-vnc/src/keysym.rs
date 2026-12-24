//! X11 keysyms for RFB key events.

use arc_core::input::Key;

fn named(key: Key) -> Option<u32> {
    Some(match key {
        Key::Enter => 0xff0d,
        Key::Tab => 0xff09,
        Key::Space => 0x20,
        Key::Backspace => 0xff08,
        Key::Delete => 0xffff,
        Key::Insert => 0xff63,
        Key::Escape => 0xff1b,
        Key::Home => 0xff50,
        Key::End => 0xff57,
        Key::PageUp => 0xff55,
        Key::PageDown => 0xff56,
        Key::ArrowLeft => 0xff51,
        Key::ArrowUp => 0xff52,
        Key::ArrowRight => 0xff53,
        Key::ArrowDown => 0xff54,
        Key::F1 => 0xffbe,
        Key::F2 => 0xffbf,
        Key::F3 => 0xffc0,
        Key::F4 => 0xffc1,
        Key::F5 => 0xffc2,
        Key::F6 => 0xffc3,
        Key::F7 => 0xffc4,
        Key::F8 => 0xffc5,
        Key::F9 => 0xffc6,
        Key::F10 => 0xffc7,
        Key::F11 => 0xffc8,
        Key::F12 => 0xffc9,
        Key::ShiftLeft => 0xffe1,
        Key::ShiftRight => 0xffe2,
        Key::ControlLeft => 0xffe3,
        Key::ControlRight => 0xffe4,
        Key::AltLeft => 0xffe9,
        Key::AltRight => 0xffea,
        // Super_L / Super_R: Command on macOS Screen Sharing, the Windows key elsewhere.
        Key::MetaLeft => 0xffeb,
        Key::MetaRight => 0xffec,
        Key::CapsLock => 0xffe5,
        Key::NumLock => 0xff7f,
        Key::ScrollLock => 0xff14,
        Key::PrintScreen => 0xff61,
        Key::Pause => 0xff13,
        Key::ContextMenu => 0xff67,
        Key::Char(_) => return None,
    })
}

/// The keysym of a printable character: ASCII and Latin-1 characters map to
/// their code point, everything else to the Unicode keysym (0x0100xxxx). The
/// character itself is what a VNC server types; modifiers stay the user's.
fn char_keysym(c: char) -> u32 {
    if (c as u32) <= 0xff {
        c as u32
    } else {
        0x0100_0000 | c as u32
    }
}

/// The key press events for `key`.
pub(crate) fn press(key: Key) -> Vec<(bool, u32)> {
    match (named(key), key.as_char()) {
        (Some(keysym), _) => vec![(true, keysym)],
        (None, Some(c)) => vec![(true, char_keysym(c))],
        (None, None) => Vec::new(),
    }
}

/// The key release events matching [`press`].
pub(crate) fn release(key: Key) -> Vec<(bool, u32)> {
    match (named(key), key.as_char()) {
        (Some(keysym), _) => vec![(false, keysym)],
        (None, Some(c)) => vec![(false, char_keysym(c))],
        (None, None) => Vec::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parse(name: &str) -> Key {
        name.parse().unwrap()
    }

    #[test]
    fn named_keys_map_to_x_keysyms() {
        assert_eq!(press(parse("enter")), vec![(true, 0xff0d)]);
        assert_eq!(press(parse("ctrl")), vec![(true, 0xffe3)]);
        assert_eq!(press(parse("meta")), vec![(true, 0xffeb)]);
        assert_eq!(release(parse("f5")), vec![(false, 0xffc2)]);
    }

    #[test]
    fn a_capital_is_its_own_keysym_without_a_synthetic_shift() {
        // x11vnc looks the keysym up in its keymap and ignores the modifier
        // the client sends, so a Shift-wrapped lowercase keysym arrived as a
        // lower-case letter there.
        let events = press(parse("A"));
        assert_eq!(events, vec![(true, u32::from(b'A'))]);
        assert_eq!(release(parse("A")), vec![(false, u32::from(b'A'))]);
    }

    #[test]
    fn plain_and_unicode_characters() {
        assert_eq!(press(parse("z")), vec![(true, u32::from(b'z'))]);
        assert_eq!(press(parse("5")), vec![(true, u32::from(b'5'))]);
        assert_eq!(press(parse("?")), vec![(true, u32::from(b'?'))]);
        assert_eq!(press(parse("é")), vec![(true, 0xe9)]);
        assert_eq!(press(parse("中")), vec![(true, 0x0100_4e2d)]);
    }
}

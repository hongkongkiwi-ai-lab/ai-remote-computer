//! X11 keysyms for RFB key events.

use arc_core::input::Key;

pub(crate) const XK_SHIFT_L: u32 = 0xffe1;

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

/// The unshifted keysym behind a US-layout character, and whether it needs Shift.
fn char_keysym(c: char) -> (u32, bool) {
    let ascii = |base: char| (u32::from(base as u8), true);
    match c {
        'A'..='Z' => (u32::from(c.to_ascii_lowercase()), true),
        'a'..='z' | '0'..='9' | ' ' => (c as u32, false),
        '~' => ascii('`'),
        '!' => ascii('1'),
        '@' => ascii('2'),
        '#' => ascii('3'),
        '$' => ascii('4'),
        '%' => ascii('5'),
        '^' => ascii('6'),
        '&' => ascii('7'),
        '*' => ascii('8'),
        '(' => ascii('9'),
        ')' => ascii('0'),
        '_' => ascii('-'),
        '+' => ascii('='),
        '{' => ascii('['),
        '}' => ascii(']'),
        '|' => ascii('\\'),
        ':' => ascii(';'),
        '"' => ascii('\''),
        '<' => ascii(','),
        '>' => ascii('.'),
        '?' => ascii('/'),
        c if (c as u32) <= 0xff => (c as u32, false),
        c => (0x0100_0000 | c as u32, c.is_uppercase()),
    }
}

/// A key press: the `(down?, keysym)` events to send, and whether a Shift key
/// was pressed on the caller's behalf and must be released with the key.
pub(crate) fn press(key: Key, shift_already_held: bool) -> (Vec<(bool, u32)>, bool) {
    match (named(key), key.as_char()) {
        (Some(keysym), _) => (vec![(true, keysym)], false),
        (None, Some(c)) => {
            let (base, needs_shift) = char_keysym(c);
            let synthetic_shift = needs_shift && !shift_already_held;
            let mut events = Vec::with_capacity(2);
            if synthetic_shift {
                events.push((true, XK_SHIFT_L));
            }
            events.push((true, base));
            (events, synthetic_shift)
        }
        (None, None) => (Vec::new(), false),
    }
}

/// A key release matching [`press`].
pub(crate) fn release(key: Key, synthetic_shift: bool) -> Vec<(bool, u32)> {
    let mut events = Vec::with_capacity(2);
    if let Some(keysym) = named(key) {
        events.push((false, keysym));
    } else if let Some(c) = key.as_char() {
        events.push((false, char_keysym(c).0));
    }
    if synthetic_shift {
        events.push((false, XK_SHIFT_L));
    }
    events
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
        assert_eq!(press(parse("enter"), false).0, vec![(true, 0xff0d)]);
        assert_eq!(press(parse("ctrl"), false).0, vec![(true, 0xffe3)]);
        assert_eq!(press(parse("meta"), false).0, vec![(true, 0xffeb)]);
        assert_eq!(release(parse("f5"), false), vec![(false, 0xffc2)]);
    }

    #[test]
    fn uppercase_adds_shift_only_when_not_already_held() {
        let (events, synthetic) = press(parse("A"), false);
        assert_eq!(events, vec![(true, XK_SHIFT_L), (true, u32::from(b'a'))]);
        assert!(synthetic);
        let (events, synthetic) = press(parse("A"), true);
        assert_eq!(events, vec![(true, u32::from(b'a'))]);
        assert!(!synthetic);
        assert_eq!(
            release(parse("A"), true),
            vec![(false, u32::from(b'a')), (false, XK_SHIFT_L)]
        );
    }

    #[test]
    fn plain_and_unicode_characters() {
        assert_eq!(press(parse("z"), false).0, vec![(true, u32::from(b'z'))]);
        assert_eq!(press(parse("5"), false).0, vec![(true, u32::from(b'5'))]);
        assert_eq!(
            press(parse("?"), false).0,
            vec![(true, XK_SHIFT_L), (true, u32::from(b'/'))]
        );
        assert_eq!(press(parse("é"), false).0, vec![(true, 0xe9)]);
        assert_eq!(press(parse("中"), false).0, vec![(true, 0x0100_4e2d)]);
    }
}

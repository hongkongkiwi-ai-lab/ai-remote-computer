//! Keyboard mapping: keys to RDP scan codes (set 1, US layout) or Unicode events.

use arc_core::input::Key;
use ironrdp::pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};

/// A physical key as the remote sees it: a set-1 scan code plus its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Scan {
    pub code: u8,
    pub prefix: Prefix,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) enum Prefix {
    #[default]
    None,
    /// `0xE0`: navigation cluster, right modifiers, Windows keys.
    Extended,
    /// `0xE1`: the Pause key sequence.
    Extended1,
}

const fn s(code: u8) -> Scan {
    Scan {
        code,
        prefix: Prefix::None,
    }
}

const fn e(code: u8) -> Scan {
    Scan {
        code,
        prefix: Prefix::Extended,
    }
}

pub(crate) fn event(scan: Scan, down: bool) -> FastPathInputEvent {
    let mut flags = match scan.prefix {
        Prefix::None => KeyboardFlags::empty(),
        Prefix::Extended => KeyboardFlags::EXTENDED,
        Prefix::Extended1 => KeyboardFlags::EXTENDED1,
    };
    if !down {
        flags |= KeyboardFlags::RELEASE;
    }
    FastPathInputEvent::KeyboardEvent(flags, scan.code)
}

/// How a key is sent: as physical scan codes or as a Unicode character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    Scans(Vec<Scan>),
    Unicode(u16),
    /// PrintScreen or Pause: a fixed multi-key sequence (see [`sequence`]).
    Sequence,
}

/// Scan codes a named key presses, in order. `Char` keys return `None`.
pub(crate) fn named(key: Key) -> Option<Vec<Scan>> {
    Some(vec![match key {
        Key::Enter => s(0x1c),
        Key::Tab => s(0x0f),
        Key::Space => s(0x39),
        Key::Backspace => s(0x0e),
        Key::Delete => e(0x53),
        Key::Insert => e(0x52),
        Key::Escape => s(0x01),
        Key::Home => e(0x47),
        Key::End => e(0x4f),
        Key::PageUp => e(0x49),
        Key::PageDown => e(0x51),
        Key::ArrowLeft => e(0x4b),
        Key::ArrowUp => e(0x48),
        Key::ArrowRight => e(0x4d),
        Key::ArrowDown => e(0x50),
        Key::F1 => s(0x3b),
        Key::F2 => s(0x3c),
        Key::F3 => s(0x3d),
        Key::F4 => s(0x3e),
        Key::F5 => s(0x3f),
        Key::F6 => s(0x40),
        Key::F7 => s(0x41),
        Key::F8 => s(0x42),
        Key::F9 => s(0x43),
        Key::F10 => s(0x44),
        Key::F11 => s(0x57),
        Key::F12 => s(0x58),
        Key::ShiftLeft => s(0x2a),
        Key::ShiftRight => s(0x36),
        Key::ControlLeft => s(0x1d),
        Key::ControlRight => e(0x1d),
        Key::AltLeft => s(0x38),
        Key::AltRight => e(0x38),
        Key::MetaLeft => e(0x5b),
        Key::MetaRight => e(0x5c),
        Key::CapsLock => s(0x3a),
        Key::NumLock => s(0x45),
        Key::ScrollLock => s(0x46),
        Key::ContextMenu => e(0x5d),
        Key::Char(_) => return None,
        // PrintScreen and Pause need multi-key sequences (see `sequence`).
        Key::PrintScreen | Key::Pause => return None,
    }])
}

/// Named keys whose press or release is a sequence rather than one key.
/// Returns `(press events, release events)`.
pub(crate) fn sequence(key: Key) -> Option<(Vec<FastPathInputEvent>, Vec<FastPathInputEvent>)> {
    match key {
        // E0 2A, E0 37 ; break E0 B7, E0 AA
        Key::PrintScreen => {
            let (shift, sysrq) = (e(0x2a), e(0x37));
            Some((
                vec![event(shift, true), event(sysrq, true)],
                vec![event(sysrq, false), event(shift, false)],
            ))
        }
        // E1 1D 45 E1 9D C5 is sent as one unit.
        Key::Pause => {
            let (ctrl, num) = (
                Scan {
                    code: 0x1d,
                    prefix: Prefix::Extended1,
                },
                Scan {
                    code: 0x45,
                    prefix: Prefix::Extended1,
                },
            );
            Some((
                vec![
                    event(ctrl, true),
                    event(num, true),
                    event(ctrl, false),
                    event(num, false),
                ],
                Vec::new(),
            ))
        }
        _ => None,
    }
}

/// The US-layout key behind an ASCII character, and whether it needs Shift.
fn us_char(c: char) -> Option<(Scan, bool)> {
    let lower = c.to_ascii_lowercase();
    let shifted = c != lower;
    // Three keyboard rows, each a contiguous run of set-1 scan codes.
    let row = |keys: &str, base: u8| keys.find(lower).map(|index| base + index as u8);
    let letter = row("qwertyuiop", 0x10)
        .or_else(|| row("asdfghjkl", 0x1e))
        .or_else(|| row("zxcvbnm", 0x2c));
    Some(match c {
        'a'..='z' | 'A'..='Z' => (s(letter?), shifted),
        '0'..='9' => (s(0x02 + "1234567890".find(c)? as u8), false),
        ' ' => (s(0x39), false),
        '-' | '_' => (s(0x0c), c == '_'),
        '=' | '+' => (s(0x0d), c == '+'),
        '[' | '{' => (s(0x1a), c == '{'),
        ']' | '}' => (s(0x1b), c == '}'),
        '\\' | '|' => (s(0x2b), c == '|'),
        ';' | ':' => (s(0x27), c == ':'),
        '\'' | '"' => (s(0x28), c == '"'),
        '`' | '~' => (s(0x29), c == '~'),
        ',' | '<' => (s(0x33), c == '<'),
        '.' | '>' => (s(0x34), c == '>'),
        '/' | '?' => (s(0x35), c == '?'),
        _ => return None,
    })
}

/// Decides how to press `key`.
///
/// * named keys always go through scan codes;
/// * a character typed as text goes through a Unicode event, which is layout
///   independent;
/// * a character pressed while Ctrl, Alt or Meta is held (`Ctrl+C`) goes through
///   its US scan code instead, because Windows does not combine modifiers with
///   Unicode input.
///
/// Returns the plan and whether Shift must be pressed on the caller's behalf.
pub(crate) fn plan(
    key: Key,
    shift_held: bool,
    shortcut_modifier_held: bool,
) -> Option<(Plan, bool)> {
    if matches!(key, Key::PrintScreen | Key::Pause) {
        return Some((Plan::Sequence, false));
    }
    if let Some(scans) = named(key) {
        return Some((Plan::Scans(scans), false));
    }
    let c = key.as_char()?;
    if shortcut_modifier_held && let Some((scan, needs_shift)) = us_char(c) {
        return Some((Plan::Scans(vec![scan]), needs_shift && !shift_held));
    }
    let unit = u16::try_from(c as u32).ok()?;
    Some((Plan::Unicode(unit), false))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn named_keys_use_set_one_scan_codes() {
        assert_eq!(named("enter".parse().unwrap()).unwrap(), vec![s(0x1c)]);
        assert_eq!(named("left".parse().unwrap()).unwrap(), vec![e(0x4b)]);
        assert_eq!(named("meta".parse().unwrap()).unwrap(), vec![e(0x5b)]);
        assert_eq!(named("f12".parse().unwrap()).unwrap(), vec![s(0x58)]);
        assert!(named("a".parse().unwrap()).is_none());
        assert_eq!(
            event(e(0x53), false),
            FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::RELEASE | KeyboardFlags::EXTENDED,
                0x53
            )
        );
    }

    #[test]
    fn text_uses_unicode_but_shortcuts_use_scan_codes() {
        let key: Key = "c".parse().unwrap();
        assert_eq!(
            plan(key, false, false).unwrap(),
            (Plan::Unicode(u16::from(b'c')), false)
        );
        assert_eq!(
            plan(key, false, true).unwrap(),
            (Plan::Scans(vec![s(0x2e)]), false)
        );
        // Shift is added for upper-case and symbols unless it is already held.
        let upper: Key = "C".parse().unwrap();
        assert_eq!(
            plan(upper, false, true).unwrap(),
            (Plan::Scans(vec![s(0x2e)]), true)
        );
        assert_eq!(
            plan(upper, true, true).unwrap(),
            (Plan::Scans(vec![s(0x2e)]), false)
        );
        let question: Key = "?".parse().unwrap();
        assert_eq!(
            plan(question, false, true).unwrap(),
            (Plan::Scans(vec![s(0x35)]), true)
        );
        // Characters outside the US layout always go through Unicode.
        let e_acute: Key = "é".parse().unwrap();
        assert_eq!(
            plan(e_acute, false, true).unwrap(),
            (Plan::Unicode(0xe9), false)
        );
        let cjk: Key = "中".parse().unwrap();
        assert_eq!(
            plan(cjk, false, false).unwrap(),
            (Plan::Unicode(0x4e2d), false)
        );
        // Named keys ignore text mode.
        let enter: Key = "enter".parse().unwrap();
        assert_eq!(
            plan(enter, false, false).unwrap(),
            (Plan::Scans(vec![s(0x1c)]), false)
        );
    }

    #[test]
    fn print_screen_and_pause_are_sequences() {
        let (press, release) = sequence(Key::PrintScreen).unwrap();
        assert_eq!(press.len(), 2);
        assert_eq!(release.len(), 2);
        let (press, release) = sequence(Key::Pause).unwrap();
        assert_eq!(press.len(), 4);
        assert!(release.is_empty());
    }
}

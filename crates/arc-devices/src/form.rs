//! The add and edit form: its fields, the validation of `arc devices add` and
//! the mapping to and from a saved device.

use std::collections::BTreeMap;
use std::fmt;

use arc_core::{Endpoint, Protocol, SecretString};
use arc_store::Device;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::Span;
use zeroize::Zeroize;

/// A text field and its cursor, a byte offset into `value`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Text {
    pub value: String,
    pub cursor: usize,
}

impl Text {
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.len();
        Self { value, cursor }
    }

    fn previous(&self) -> usize {
        (0..self.cursor)
            .rev()
            .find(|&i| self.value.is_char_boundary(i))
            .unwrap_or(0)
    }

    fn following(&self) -> usize {
        (self.cursor + 1..=self.value.len())
            .find(|&i| self.value.is_char_boundary(i))
            .unwrap_or(self.value.len())
    }

    fn line_start(&self) -> usize {
        self.value[..self.cursor].rfind('\n').map_or(0, |i| i + 1)
    }

    fn line_end(&self) -> usize {
        self.value[self.cursor..]
            .find('\n')
            .map_or(self.value.len(), |i| self.cursor + i)
    }

    pub fn insert(&mut self, c: char) {
        self.value.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }

    /// Removes the character left of the cursor; `false` at the start of the text.
    pub fn backspace(&mut self) -> bool {
        let start = self.previous();
        if start == self.cursor {
            return false;
        }
        self.value.replace_range(start..self.cursor, "");
        self.cursor = start;
        true
    }

    pub fn delete(&mut self) {
        self.value.replace_range(self.cursor..self.following(), "");
    }

    pub fn left(&mut self) {
        self.cursor = self.previous();
    }

    pub fn right(&mut self) {
        self.cursor = self.following();
    }

    pub fn home(&mut self) {
        self.cursor = self.line_start();
    }

    pub fn end(&mut self) {
        self.cursor = self.line_end();
    }

    /// Moves the cursor to the line above; `false` on the first line.
    pub fn up(&mut self) -> bool {
        self.move_vertically(false)
    }

    /// Moves the cursor to the line below; `false` on the last line.
    pub fn down(&mut self) -> bool {
        self.move_vertically(true)
    }

    fn move_vertically(&mut self, down: bool) -> bool {
        let start = self.line_start();
        let offset = self.value[start..self.cursor].chars().count();
        let target = if down {
            match self.value[self.cursor..].find('\n') {
                Some(i) => self.cursor + i + 1,
                None => return false,
            }
        } else {
            if start == 0 {
                return false;
            }
            self.value[..start - 1].rfind('\n').map_or(0, |i| i + 1)
        };
        let end = self.value[target..]
            .find('\n')
            .map_or(self.value.len(), |i| target + i);
        self.cursor = self.value[target..end]
            .char_indices()
            .nth(offset)
            .map_or(end, |(i, _)| target + i);
        true
    }
}

/// Shows `text` in `width` columns around the cursor: where the window starts
/// (a byte offset) and the cursor's column inside it.
pub fn window(text: &str, cursor: usize, width: usize) -> (usize, usize) {
    let mut start = 0;
    let mut column = Span::raw(&text[..cursor]).width();
    while column >= width && start < cursor {
        start += text[start..].chars().next().map_or(0, char::len_utf8);
        column = Span::raw(&text[start..cursor]).width();
    }
    (start, column)
}

/// The password field. What was typed is masked on screen and wiped on drop.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Password {
    typed: String,
    /// The device had a password when the form opened.
    saved: bool,
    /// Backspace on the empty field asks to drop the saved password.
    remove: bool,
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password")
            .field(
                "typed",
                &format_args!("{} characters", self.typed.chars().count()),
            )
            .field("saved", &self.saved)
            .field("remove", &self.remove)
            .finish()
    }
}

impl Password {
    fn new(saved: bool) -> Self {
        Self {
            typed: String::new(),
            saved,
            remove: false,
        }
    }

    /// What the empty field says about the saved password.
    pub fn placeholder(&self) -> &'static str {
        if !self.typed.is_empty() {
            return "";
        }
        match (self.saved, self.remove) {
            (true, false) => "kept: type a new password, or Backspace removes it",
            (true, true) => "the saved password will be removed (Backspace keeps it)",
            _ => "",
        }
    }

    /// One `*` per typed character.
    pub fn masked(&self) -> String {
        "*".repeat(self.typed.chars().count())
    }

    fn insert(&mut self, c: char) {
        self.typed.push(c);
    }

    fn backspace(&mut self) {
        if self.typed.pop().is_none() && self.saved {
            self.remove = !self.remove;
        }
    }

    /// The password to save: what was typed, else the removal, else the saved one.
    fn secret(&self, previous: Option<&Device>) -> Option<SecretString> {
        if !self.typed.is_empty() {
            return Some(SecretString::new(self.typed.clone()));
        }
        if self.remove {
            return None;
        }
        previous.and_then(|device| device.endpoint.password.clone())
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.typed.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Protocol,
    Host,
    Port,
    Username,
    Password,
    Tags,
    Notes,
    Options,
}

impl Field {
    const ALL: [Field; 9] = [
        Field::Name,
        Field::Protocol,
        Field::Host,
        Field::Port,
        Field::Username,
        Field::Password,
        Field::Tags,
        Field::Notes,
        Field::Options,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Field::Name => "Name",
            Field::Protocol => "Protocol",
            Field::Host => "Host",
            Field::Port => "Port",
            Field::Username => "User name",
            Field::Password => "Password",
            Field::Tags => "Tags",
            Field::Notes => "Notes",
            Field::Options => "Options",
        }
    }
}

/// What a key press in the form asks the caller to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormEvent {
    None,
    Save,
    Cancel,
    /// Esc on a form with changes: the next Esc cancels.
    EscapeArmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// The device being edited, by name; `None` for a new device.
    pub original: Option<String>,
    pub name: Text,
    /// Index into [`Protocol::all`].
    pub protocol: usize,
    pub host: Text,
    pub port: Text,
    pub username: Text,
    pub password: Password,
    /// Comma separated.
    pub tags: Text,
    pub notes: Text,
    /// One `KEY=VALUE` per line.
    pub options: Text,
    focus: Field,
    /// Anything was changed since the form opened.
    changed: bool,
    escape_armed: bool,
}

/// The `KEY=VALUE` lines of the Options field, with the rules of `--option`.
pub fn parse_options(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut options = BTreeMap::new();
    for pair in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(format!("option {pair:?} must be written as KEY=VALUE"));
        };
        if key.trim().is_empty() {
            return Err(format!("option {pair:?} has an empty key"));
        }
        options.insert(key.trim().to_string(), value.trim().to_string());
    }
    Ok(options)
}

/// Tags as `--tag` would take them: separated by commas, so that one may hold spaces.
pub fn split_tags(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_string)
        .collect()
}

impl Form {
    pub fn new() -> Self {
        Self {
            original: None,
            name: Text::default(),
            protocol: 0,
            host: Text::default(),
            port: Text::default(),
            username: Text::default(),
            password: Password::default(),
            tags: Text::default(),
            notes: Text::default(),
            options: Text::default(),
            focus: Field::Name,
            changed: false,
            escape_armed: false,
        }
    }

    /// A form for `device`. Its password is not copied into the form: the field
    /// stays empty and the saved password is kept unless the user types a new one.
    pub fn from_device(device: &Device) -> Self {
        let endpoint = &device.endpoint;
        let mut form = Self::new();
        form.original = Some(device.name.clone());
        form.name = Text::new(device.name.clone());
        form.protocol = Protocol::all()
            .iter()
            .position(|protocol| *protocol == endpoint.protocol)
            .unwrap_or(0);
        form.host = Text::new(endpoint.host.clone());
        form.port = Text::new(
            endpoint
                .port
                .map(|port| port.to_string())
                .unwrap_or_default(),
        );
        form.username = Text::new(endpoint.username.clone().unwrap_or_default());
        form.password = Password::new(
            endpoint
                .password
                .as_ref()
                .is_some_and(|password| !password.is_empty()),
        );
        form.tags = Text::new(device.tags.join(", "));
        form.notes = Text::new(device.notes.clone().unwrap_or_default());
        form.options = Text::new(
            endpoint
                .options
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        form.focus = Field::Protocol;
        form
    }

    pub fn field(&self) -> Field {
        self.focus
    }

    pub fn protocol(&self) -> Protocol {
        Protocol::all()[self.protocol]
    }

    /// The device the form describes. `previous` is the device being edited;
    /// its password is kept when the field is left alone.
    pub fn to_device(&self, previous: Option<&Device>) -> Result<Device, String> {
        let protocol = self.protocol();
        let port = match self.port.value.trim() {
            "" => None,
            value => Some(
                value
                    .parse::<u16>()
                    .map_err(|error| format!("invalid value {value:?} for port: {error}"))?,
            ),
        };
        let options = parse_options(&self.options.value)?;
        if protocol == Protocol::Rustdesk && !options.contains_key("server") {
            return Err(
                "rustdesk devices need a server option: server=HOST:PORT (the rendezvous server)"
                    .into(),
            );
        }
        let endpoint = Endpoint {
            protocol,
            host: self.host.value.trim().to_string(),
            port,
            username: Some(self.username.value.trim().to_string()).filter(|user| !user.is_empty()),
            password: self.password.secret(previous),
            options,
        };
        let mut device =
            Device::new(self.name.value.trim(), endpoint).map_err(|error| error.to_string())?;
        device.tags = split_tags(&self.tags.value);
        device.notes = Some(self.notes.value.clone()).filter(|notes| !notes.trim().is_empty());
        Ok(device)
    }

    pub fn on_key(&mut self, key: KeyEvent) -> FormEvent {
        let armed = std::mem::take(&mut self.escape_armed);
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return if key.code == KeyCode::Char('s') {
                FormEvent::Save
            } else {
                FormEvent::None
            };
        }
        let plain = key.modifiers.difference(KeyModifiers::SHIFT).is_empty();
        match key.code {
            KeyCode::Esc if self.changed && !armed => {
                self.escape_armed = true;
                return FormEvent::EscapeArmed;
            }
            KeyCode::Esc => return FormEvent::Cancel,
            KeyCode::Tab => return self.step(true),
            KeyCode::BackTab => return self.step(false),
            _ => {}
        }
        // In Options, the arrow keys move between lines and Enter adds one.
        if self.focus == Field::Options {
            let moved = match key.code {
                KeyCode::Enter => {
                    self.options.insert('\n');
                    self.changed = true;
                    return FormEvent::None;
                }
                KeyCode::Up => self.options.up(),
                KeyCode::Down => self.options.down(),
                _ => false,
            };
            if moved {
                return FormEvent::None;
            }
        }
        if matches!(key.code, KeyCode::Up | KeyCode::Down) {
            self.step(key.code == KeyCode::Down);
            return FormEvent::None;
        }
        let edited = match self.focus {
            // The name of a saved device cannot change: add the new name and remove the old one.
            Field::Name if self.original.is_some() => false,
            Field::Protocol => return self.protocol_key(key.code, plain),
            Field::Password => match key.code {
                KeyCode::Enter => return FormEvent::Save,
                KeyCode::Backspace => {
                    self.password.backspace();
                    true
                }
                KeyCode::Char(c) if plain => {
                    self.password.insert(c);
                    true
                }
                _ => false,
            },
            field => {
                let Some(text) = self.text_mut(field) else {
                    return FormEvent::None;
                };
                match key.code {
                    KeyCode::Enter => return FormEvent::Save,
                    KeyCode::Left => {
                        text.left();
                        false
                    }
                    KeyCode::Right => {
                        text.right();
                        false
                    }
                    KeyCode::Home => {
                        text.home();
                        false
                    }
                    KeyCode::End => {
                        text.end();
                        false
                    }
                    KeyCode::Backspace => text.backspace(),
                    KeyCode::Delete => {
                        text.delete();
                        true
                    }
                    KeyCode::Char(c) if plain => {
                        text.insert(c);
                        true
                    }
                    _ => false,
                }
            }
        };
        self.changed |= edited;
        FormEvent::None
    }

    fn text_mut(&mut self, field: Field) -> Option<&mut Text> {
        match field {
            Field::Name => Some(&mut self.name),
            Field::Host => Some(&mut self.host),
            Field::Port => Some(&mut self.port),
            Field::Username => Some(&mut self.username),
            Field::Tags => Some(&mut self.tags),
            Field::Notes => Some(&mut self.notes),
            Field::Options => Some(&mut self.options),
            Field::Protocol | Field::Password => None,
        }
    }

    fn protocol_key(&mut self, code: KeyCode, plain: bool) -> FormEvent {
        let count = Protocol::all().len();
        match code {
            KeyCode::Enter => return FormEvent::Save,
            KeyCode::Char(' ') | KeyCode::Right => {
                self.protocol = (self.protocol + 1) % count;
                self.changed = true;
            }
            KeyCode::Left => {
                self.protocol = (self.protocol + count - 1) % count;
                self.changed = true;
            }
            // A letter jumps to the next protocol whose name starts with it.
            KeyCode::Char(c) if plain => {
                self.protocol = (1..=count)
                    .map(|step| (self.protocol + step) % count)
                    .find(|&index| {
                        Protocol::all()[index]
                            .to_string()
                            .starts_with(c.to_ascii_lowercase())
                    })
                    .unwrap_or(self.protocol);
                self.changed = true;
            }
            _ => {}
        }
        FormEvent::None
    }

    fn step(&mut self, forward: bool) -> FormEvent {
        let mut stops: Vec<Field> = Field::ALL
            .into_iter()
            .filter(|field| *field != Field::Name || self.original.is_none())
            .collect();
        if !forward {
            stops.reverse();
        }
        let at = stops.iter().position(|field| *field == self.focus);
        self.focus = stops[(at.unwrap_or(0) + 1) % stops.len()];
        FormEvent::None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn form(name: &str, host: &str) -> Form {
        let mut form = Form::new();
        form.name = Text::new(name);
        form.host = Text::new(host);
        form
    }

    fn error(form: &Form) -> String {
        form.to_device(None).unwrap_err()
    }

    #[test]
    fn device_names_follow_the_store_rules() {
        assert_eq!(
            error(&form("bad name", "nas.local")),
            "invalid device: device name \"bad name\" must be 1-64 characters: letters, digits, '-', '_' or '.'"
        );
        assert!(error(&form("", "nas.local")).contains("device name \"\""));
        assert!(error(&form(&"n".repeat(65), "nas.local")).contains("must be 1-64"));
        assert_eq!(
            form("nas_1.example", "nas.local")
                .to_device(None)
                .unwrap()
                .name,
            "nas_1.example"
        );
    }

    #[test]
    fn ports_are_u16_like_the_flag() {
        let mut form = form("nas", "nas.local");
        form.port = Text::new("abc");
        assert_eq!(
            error(&form),
            "invalid value \"abc\" for port: invalid digit found in string"
        );
        form.port = Text::new("70000");
        assert_eq!(
            error(&form),
            "invalid value \"70000\" for port: number too large to fit in target type"
        );
        form.port = Text::new(" 5901 ");
        assert_eq!(form.to_device(None).unwrap().endpoint.port, Some(5901));
        form.port = Text::default();
        assert_eq!(form.to_device(None).unwrap().endpoint.port, None);
    }

    #[test]
    fn options_follow_the_option_flag_rules() {
        assert_eq!(
            parse_options("security"),
            Err("option \"security\" must be written as KEY=VALUE".to_string())
        );
        assert_eq!(
            parse_options("a=1\n  =x"),
            Err("option \"=x\" has an empty key".to_string())
        );
        let options = parse_options(" security = ard\n\n  tls=strict  \na=1=x\na=2").unwrap();
        assert_eq!(
            options.into_iter().collect::<Vec<_>>(),
            [
                ("a".to_string(), "2".to_string()),
                ("security".to_string(), "ard".to_string()),
                ("tls".to_string(), "strict".to_string()),
            ]
        );

        let mut form = form("nas", "nas.local");
        form.options = Text::new("security");
        assert_eq!(
            form.to_device(None).unwrap_err(),
            "option \"security\" must be written as KEY=VALUE"
        );
    }

    #[test]
    fn protocols_keep_the_rules_of_the_command() {
        let mut rdp = form("win", "10.0.0.5");
        rdp.protocol = 2;
        assert_eq!(
            error(&rdp),
            "invalid device: invalid argument: rdp devices need a username"
        );
        rdp.username = Text::new("admin");
        assert_eq!(
            rdp.to_device(None).unwrap().endpoint.protocol,
            Protocol::Rdp
        );

        let mut rustdesk = form("desk", "123456789");
        rustdesk.protocol = 3;
        assert!(
            error(&rustdesk).starts_with("rustdesk devices need a server option"),
            "{}",
            error(&rustdesk)
        );
        rustdesk.options = Text::new("server=relay.example:21116");
        let device = rustdesk.to_device(None).unwrap();
        assert_eq!(
            device.endpoint.option("server"),
            Some("relay.example:21116")
        );
        assert_eq!(device.endpoint.effective_port(), None);
    }

    #[test]
    fn hosts_keep_the_rules_of_the_command() {
        assert_eq!(
            error(&form("nas", "  ")),
            "invalid device: invalid argument: device host is empty"
        );
        assert_eq!(
            error(&form("nas", "nas local")),
            "invalid device: invalid argument: device host \"nas local\" contains whitespace"
        );
        assert_eq!(
            form("nas", " nas.local ")
                .to_device(None)
                .unwrap()
                .endpoint
                .host,
            "nas.local"
        );
    }

    #[test]
    fn a_device_round_trips_without_its_password_entering_the_form() {
        let mut device = form("nas", "nas.local").to_device(None).unwrap();
        device.endpoint.password = Some(SecretString::new("hunter2"));
        device.tags = vec!["lab".into(), "home office".into()];
        device.notes = Some("under the desk".into());
        device
            .endpoint
            .options
            .insert("ssh".into(), "admin@nas.local".into());

        let form = Form::from_device(&device);
        assert_eq!(form.password.masked(), "");
        assert_eq!(form.tags.value, "lab, home office");
        assert_eq!(form.options.value, "ssh=admin@nas.local");
        assert_eq!(
            format!("{:?}", form.password),
            "Password { typed: 0 characters, saved: true, remove: false }"
        );

        let saved = form.to_device(Some(&device)).unwrap();
        assert_eq!(saved, device);

        let copied = form.to_device(None).unwrap();
        assert_eq!(copied.endpoint.password, None, "the form holds no password");
        assert_eq!(copied.name, "nas");
        assert_eq!(copied.tags, ["lab", "home office"]);
    }

    #[test]
    fn tags_split_on_commas_and_white_space() {
        assert_eq!(
            split_tags(" lab, home office ,prod,  "),
            ["lab", "home office", "prod"]
        );
        assert!(split_tags(" , ").is_empty());
    }

    #[test]
    fn the_password_is_masked_and_the_saved_one_is_kept_or_removed() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        let mut device = form("nas", "nas.local").to_device(None).unwrap();
        device.endpoint.password = Some(SecretString::new("hunter2"));

        let mut edit = Form::from_device(&device);
        edit.focus = Field::Password;
        assert_eq!(edit.password.masked(), "");
        assert_eq!(
            edit.password.placeholder(),
            "kept: type a new password, or Backspace removes it"
        );
        edit.on_key(key(KeyCode::Char('x')));
        assert_eq!(edit.password.masked(), "*");
        assert_eq!(edit.password.placeholder(), "");
        assert_eq!(
            edit.to_device(Some(&device)).unwrap().endpoint.password,
            Some(SecretString::new("x"))
        );
        edit.on_key(key(KeyCode::Backspace));
        edit.on_key(key(KeyCode::Backspace));
        assert_eq!(
            edit.password.placeholder(),
            "the saved password will be removed (Backspace keeps it)"
        );
        assert_eq!(
            edit.to_device(Some(&device)).unwrap().endpoint.password,
            None
        );
        edit.on_key(key(KeyCode::Backspace));
        assert_eq!(edit.to_device(Some(&device)).unwrap(), device);

        let mut add = form("nas", "nas.local");
        add.focus = Field::Password;
        add.on_key(key(KeyCode::Backspace));
        assert_eq!(add.password.placeholder(), "");
        assert_eq!(add.to_device(None).unwrap().endpoint.password, None);
    }

    #[test]
    fn text_editing_moves_the_cursor_by_lines() {
        let mut text = Text::new("ab\ncd");
        assert!(text.up());
        assert_eq!(text.cursor, 2);
        text.insert('X');
        assert_eq!(text.value, "abX\ncd");
        assert!(text.down());
        assert_eq!(text.cursor, text.value.len());
        assert!(text.up());
        assert_eq!(&text.value[..text.cursor], "ab");
        text.home();
        assert_eq!(text.cursor, 0);
        text.end();
        assert_eq!(&text.value[..text.cursor], "abX");
        assert!(text.backspace());
        assert_eq!(text.value, "ab\ncd");
        text.delete();
        assert_eq!(text.value, "abcd");
        text.left();
        assert_eq!(&text.value[..text.cursor], "a");
        assert!(!text.up());
    }

    #[test]
    fn the_window_keeps_the_cursor_on_screen() {
        assert_eq!(window("abcdef", 3, 10), (0, 3));
        assert_eq!(window("abcdef", 5, 3), (3, 2));
        assert_eq!(window("日本語", 6, 4), (3, 2));
        assert_eq!(window("", 0, 0), (0, 0));
    }

    #[test]
    fn keys_move_between_fields_and_ask_to_save_or_cancel() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        let ctrl = |c: char| KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
        let mut add = Form::new();
        add.on_key(key(KeyCode::Tab));
        assert_eq!(add.field(), Field::Protocol);
        add.on_key(key(KeyCode::Char(' ')));
        assert_eq!(add.protocol(), Protocol::Ard);
        add.on_key(key(KeyCode::Char('r')));
        add.on_key(key(KeyCode::Char('r')));
        assert_eq!(add.protocol(), Protocol::Rustdesk);
        add.on_key(key(KeyCode::BackTab));
        assert_eq!(add.field(), Field::Name, "back from the second field");
        assert_eq!(add.on_key(key(KeyCode::Esc)), FormEvent::EscapeArmed);
        assert_eq!(add.on_key(key(KeyCode::Esc)), FormEvent::Cancel);
        assert_eq!(add.on_key(ctrl('s')), FormEvent::Save);
        assert_eq!(add.on_key(ctrl('c')), FormEvent::None);

        let device = form("nas", "nas.local").to_device(None).unwrap();
        let mut edit = Form::from_device(&device);
        assert_eq!(edit.field(), Field::Protocol);
        edit.on_key(key(KeyCode::BackTab));
        assert_eq!(edit.field(), Field::Options, "the name is not a stop");
        edit.on_key(key(KeyCode::Char('a')));
        edit.on_key(key(KeyCode::Enter));
        edit.on_key(key(KeyCode::Char('b')));
        assert_eq!(edit.options.value, "a\nb");
        assert_eq!(&edit.options.value[..edit.options.cursor], "a\nb");
        edit.on_key(key(KeyCode::Up));
        assert_eq!(edit.options.cursor, 1);
        assert_eq!(edit.on_key(key(KeyCode::Esc)), FormEvent::EscapeArmed);
        assert_eq!(edit.on_key(key(KeyCode::Esc)), FormEvent::Cancel);
    }
}

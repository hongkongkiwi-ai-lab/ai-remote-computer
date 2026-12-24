//! The screens, drawn on ratatui's `TestBackend` and driven by key events.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use arc_core::{Endpoint, Protocol, SecretString};
use arc_store::{Device, DeviceStore, MasterKey};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::App;

/// A UI on a terminal of the given size, over a store in a temporary directory.
struct Ui {
    _dir: tempfile::TempDir,
    app: App,
    terminal: Terminal<TestBackend>,
}

/// One device of the test store: name, protocol, host, port (`None` for the
/// protocol default), user name, and whether it has the password `hunter2`.
type Seed = (
    &'static str,
    Protocol,
    &'static str,
    Option<u16>,
    &'static str,
    bool,
);

/// Three devices; the list shows them in name order: `mac`, `nas`, `win`.
fn seeds() -> Vec<Seed> {
    vec![
        ("win", Protocol::Rdp, "10.0.0.5", None, "admin", true),
        ("nas", Protocol::Vnc, "192.168.1.10", None, "", true),
        ("mac", Protocol::Ard, "macmini.local", None, "alice", false),
    ]
}

fn nas() -> Vec<Seed> {
    vec![("nas", Protocol::Vnc, "192.168.1.10", None, "alice", true)]
}

impl Ui {
    fn new(width: u16, height: u16, devices: &[Seed]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = DeviceStore::open(
            dir.path().join("devices.enc"),
            &MasterKey::random().unwrap(),
        )
        .unwrap();
        for (name, protocol, host, port, user, password) in devices {
            let mut endpoint = Endpoint::new(*protocol, *host);
            endpoint.port = *port;
            endpoint.username = (!user.is_empty()).then(|| user.to_string());
            endpoint.password = password.then(|| SecretString::new("hunter2"));
            store.upsert(Device::new(*name, endpoint).unwrap()).unwrap();
        }
        Self {
            app: App::new(store, tokio::runtime::Handle::current()),
            terminal: Terminal::new(TestBackend::new(width, height)).unwrap(),
            _dir: dir,
        }
    }

    fn key(&mut self, code: KeyCode) {
        self.app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn ctrl(&mut self, c: char) {
        self.app
            .on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    fn typed(&mut self, text: &str) {
        for c in text.chars() {
            self.key(KeyCode::Char(c));
        }
    }

    fn tabs(&mut self, count: usize) {
        for _ in 0..count {
            self.key(KeyCode::Tab);
        }
    }

    fn backspaces(&mut self, count: usize) {
        for _ in 0..count {
            self.key(KeyCode::Backspace);
        }
    }

    /// Draws the screen and returns its lines without the blank padding.
    fn screen(&mut self) -> Vec<String> {
        let frame = self
            .terminal
            .draw(|frame| crate::ui::draw(&self.app, frame))
            .unwrap();
        frame
            .buffer
            .content()
            .chunks(usize::from(frame.area.width))
            .map(|row| {
                row.iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect()
    }

    fn text(&mut self) -> String {
        self.screen().join("\n")
    }

    fn line_with(&mut self, needle: &str) -> String {
        let screen = self.screen();
        screen
            .iter()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("no line contains {needle:?}:\n{}", screen.join("\n")))
            .clone()
    }

    /// The status line, the one above the footer.
    fn status(&mut self) -> String {
        let screen = self.screen();
        screen[screen.len() - 2].trim().to_string()
    }

    fn password_of(&self, name: &str) -> Option<SecretString> {
        self.app.device(name).unwrap().endpoint.password.clone()
    }
}

#[tokio::test]
async fn the_list_shows_devices_in_name_order_and_never_a_password() {
    let mut ui = Ui::new(100, 12, &seeds());
    let screen = ui.screen();
    let mac = screen
        .iter()
        .position(|line| line.contains("macmini.local:5900"))
        .unwrap();
    let nas = screen
        .iter()
        .position(|line| line.contains("192.168.1.10:5900"))
        .unwrap();
    let win = screen
        .iter()
        .position(|line| line.contains("10.0.0.5:3389"))
        .unwrap();
    assert!(mac < nas && nas < win, "{}", screen.join("\n"));
    assert!(
        screen[mac].starts_with("> mac"),
        "the first device is selected"
    );
    assert!(
        screen[mac].contains(" ard ")
            && screen[mac].contains(" alice ")
            && screen[mac].contains("none")
    );
    assert!(screen[nas].contains(" vnc ") && screen[nas].contains(" set"));
    assert!(screen[0].contains("3 devices") && screen[0].contains("devices.enc"));
    assert!(ui.status().is_empty());
    assert!(!screen.join("\n").contains("hunter2"));
}

#[tokio::test]
async fn keys_navigate_and_the_filter_narrows_the_list_as_you_type() {
    let mut ui = Ui::new(100, 12, &seeds());
    ui.key(KeyCode::Down);
    assert!(ui.line_with("192.168.1.10").starts_with("> nas"));
    ui.key(KeyCode::End);
    assert!(ui.line_with("10.0.0.5").starts_with("> win"));
    ui.key(KeyCode::Char('k'));
    assert!(ui.line_with("192.168.1.10").starts_with("> nas"));

    ui.key(KeyCode::Char('/'));
    ui.typed("ALICE");
    let screen = ui.screen();
    assert!(screen.iter().any(|line| line.contains("macmini.local")));
    assert!(!screen.iter().any(|line| line.contains("192.168.1.10")));
    assert!(!screen.iter().any(|line| line.contains("10.0.0.5")));
    assert!(
        screen[0].contains("1 of 3 devices match \"ALICE\""),
        "{}",
        screen[0]
    );
    assert_eq!(ui.status(), "/ALICE");
    ui.typed(" rdp");
    assert!(ui.text().contains("No device matches \"ALICE rdp\""));
    ui.backspaces(4);
    assert!(
        ui.line_with("macmini.local").starts_with("> mac"),
        "the one match is selected"
    );

    ui.key(KeyCode::Enter);
    let screen = ui.screen();
    assert!(screen[0].contains("1 of 3 devices match"));
    assert!(screen.iter().any(|line| line.contains("none")));
    ui.key(KeyCode::Char('/'));
    ui.key(KeyCode::Esc);
    assert!(ui.text().contains("10.0.0.5:3389"));
    assert!(!ui.text().contains("match"), "Esc cleared the filter");
    assert!(ui.line_with("macmini.local").starts_with("> mac"));
}

#[tokio::test]
async fn adding_a_device_types_into_the_form_and_masks_the_password() {
    let mut ui = Ui::new(100, 24, &[]);
    assert!(ui.text().contains("No devices saved yet"));
    ui.key(KeyCode::Char('a'));
    let screen = ui.text();
    assert!(screen.contains("Add device"));
    assert!(screen.contains("New device: Tab moves on"));
    ui.typed("nas");
    ui.tabs(1);
    ui.key(KeyCode::Char('r'));
    assert!(ui.text().contains(" rdp  Windows Remote Desktop "));
    ui.tabs(1);
    ui.typed("10.0.0.5");
    ui.tabs(1);
    ui.typed("3390");
    ui.tabs(1);
    ui.typed("admin");
    ui.tabs(1);
    ui.typed("s3cret");
    let screen = ui.text();
    assert!(
        screen.contains("******"),
        "the password is masked:\n{screen}"
    );
    assert!(!screen.contains("s3cret"));
    ui.tabs(1);
    ui.typed("lab, win");
    ui.tabs(1);
    ui.typed("kiosk");
    ui.tabs(1);
    ui.typed("tls=strict");
    ui.key(KeyCode::Enter);
    ui.typed("domain=corp");
    let screen = ui.text();
    assert!(
        screen.contains("tls=strict") && screen.contains("domain=corp"),
        "{screen}"
    );

    ui.ctrl('s');
    let screen = ui.text();
    assert!(
        screen.contains("1 device") && !screen.contains("Add device"),
        "{screen}"
    );
    let row = ui.line_with("10.0.0.5:3390");
    assert!(row.starts_with("> nas"));
    assert!(
        row.contains(" rdp ")
            && row.contains(" admin ")
            && row.contains(" set ")
            && row.contains("lab, win")
    );
    assert!(!screen.contains("s3cret") && !screen.contains("******"));
    assert!(
        ui.status().starts_with("saved device nas"),
        "{}",
        ui.status()
    );

    let saved = ui.app.device("nas").unwrap().clone();
    assert_eq!(saved.endpoint.port, Some(3390));
    assert_eq!(saved.tags, ["lab", "win"]);
    assert_eq!(saved.notes.as_deref(), Some("kiosk"));
    assert_eq!(
        saved.endpoint.options.into_iter().collect::<Vec<_>>(),
        [
            ("domain".to_string(), "corp".to_string()),
            ("tls".to_string(), "strict".to_string())
        ]
    );
    assert_eq!(
        saved.endpoint.password.as_ref().map(SecretString::expose),
        Some("s3cret")
    );
}

#[tokio::test]
async fn saving_shows_the_errors_of_the_command_and_keeps_the_typing() {
    let mut ui = Ui::new(100, 24, &seeds());
    ui.key(KeyCode::Char('a'));
    ui.typed("nas");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "device nas is already saved; press e to edit it"
    );

    ui.backspaces(3);
    ui.typed("bad name");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "invalid device: device name \"bad name\" must be 1-64 characters: letters, digits, '-', '_' or '.'"
    );
    assert!(ui.text().contains("bad name"), "the typing is kept");
    ui.key(KeyCode::Home);
    for _ in 0..8 {
        ui.key(KeyCode::Delete);
    }
    ui.typed("lab");
    ui.tabs(2);
    ui.typed("  ");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "invalid device: invalid argument: device host is empty"
    );
    ui.typed("lab local");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "invalid device: invalid argument: device host \"lab local\" contains whitespace"
    );
    ui.key(KeyCode::End);
    ui.backspaces(11);
    ui.typed("lab.local");
    ui.tabs(1);
    ui.typed("abc");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "invalid value \"abc\" for port: invalid digit found in string"
    );
    ui.backspaces(3);
    ui.typed("70000");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "invalid value \"70000\" for port: number too large to fit in target type"
    );
    ui.backspaces(5);
    ui.tabs(5);
    ui.typed("security");
    ui.ctrl('s');
    assert_eq!(
        ui.status(),
        "option \"security\" must be written as KEY=VALUE"
    );
    ui.typed("=ard");
    ui.key(KeyCode::Home);
    for _ in 0..8 {
        ui.key(KeyCode::Delete);
    }
    ui.ctrl('s');
    assert_eq!(ui.status(), "option \"=ard\" has an empty key");
    ui.key(KeyCode::End);
    ui.backspaces(4);
    ui.ctrl('s');
    assert!(
        ui.status().starts_with("saved device lab in"),
        "{}",
        ui.status()
    );
    let saved = ui.app.device("lab").unwrap();
    assert_eq!(saved.endpoint.port, None);
    assert_eq!(saved.endpoint.option("security"), None);
}

#[tokio::test]
async fn protocol_rules_show_in_the_status_line_and_escape_discards_twice() {
    let mut ui = Ui::new(100, 24, &[]);
    ui.key(KeyCode::Char('a'));
    ui.typed("win");
    ui.tabs(1);
    ui.key(KeyCode::Char('r'));
    ui.tabs(1);
    ui.typed("10.0.0.5");
    ui.key(KeyCode::Enter);
    assert_eq!(
        ui.status(),
        "invalid device: invalid argument: rdp devices need a username"
    );
    assert!(ui.text().contains("Add device"), "still in the form");

    ui.key(KeyCode::Esc);
    assert_eq!(ui.status(), "Press Esc again to discard what you typed");
    assert!(ui.text().contains("10.0.0.5"));
    ui.key(KeyCode::Esc);
    assert_eq!(ui.status(), "Nothing saved");
    assert!(ui.text().contains("No devices saved yet"));

    ui.key(KeyCode::Char('a'));
    ui.typed("desk");
    ui.tabs(1);
    ui.key(KeyCode::Char('r'));
    ui.key(KeyCode::Char('r'));
    ui.tabs(1);
    ui.typed("123456789");
    ui.key(KeyCode::Enter);
    assert!(
        ui.status()
            .starts_with("rustdesk devices need a server option"),
        "{}",
        ui.status()
    );
    ui.tabs(6);
    ui.typed("server=relay.example:21116");
    ui.ctrl('s');
    assert!(
        ui.status().starts_with("saved device desk"),
        "{}",
        ui.status()
    );
    assert!(ui.line_with("123456789").contains(" rustdesk "));
}

#[tokio::test]
async fn editing_keeps_the_saved_password_unless_it_is_changed() {
    let mut ui = Ui::new(100, 24, &nas());
    ui.key(KeyCode::Char('e'));
    let screen = ui.text();
    assert!(screen.contains("Edit device"), "{screen}");
    assert!(screen.contains("kept: type a new password"), "{screen}");
    assert!(!screen.contains("hunter2"));

    ui.key(KeyCode::Tab);
    ui.key(KeyCode::End);
    ui.backspaces(11);
    ui.typed("nas.local");
    ui.ctrl('s');
    assert!(
        ui.status().starts_with("saved device nas"),
        "{}",
        ui.status()
    );
    assert!(ui.line_with("nas.local:5900").contains(" set"));
    assert_eq!(
        ui.password_of("nas").as_ref().map(SecretString::expose),
        Some("hunter2")
    );

    ui.key(KeyCode::Char('e'));
    ui.tabs(4);
    ui.key(KeyCode::Backspace);
    assert!(ui.text().contains("the saved password will be removed"));
    ui.key(KeyCode::Backspace);
    assert!(ui.text().contains("kept: type a new password"));
    ui.key(KeyCode::Backspace);
    ui.ctrl('s');
    assert!(ui.line_with("nas.local:5900").contains(" none"));
    assert_eq!(ui.password_of("nas"), None);
}

#[tokio::test]
async fn removing_asks_for_confirmation() {
    let mut ui = Ui::new(100, 12, &seeds());
    ui.key(KeyCode::Char('d'));
    assert_eq!(ui.status(), "Remove device \"mac\"? (y/n)");
    ui.key(KeyCode::Char('n'));
    assert!(
        ui.text().contains("macmini.local:5900"),
        "anything but y keeps it"
    );
    ui.key(KeyCode::Delete);
    ui.key(KeyCode::Char('y'));
    assert_eq!(ui.status(), "removed device mac");
    assert!(!ui.text().contains("macmini.local"));
    assert!(ui.text().contains("2 devices"));
    assert!(
        ui.line_with("192.168.1.10").starts_with("> nas"),
        "the next device is selected"
    );
    assert!(ui.app.device("mac").is_none());
    assert!(ui.app.device("nas").is_some());
}

#[tokio::test]
async fn removing_the_last_device_leaves_an_empty_list() {
    let mut ui = Ui::new(100, 12, &nas());
    ui.key(KeyCode::Char('d'));
    ui.key(KeyCode::Char('y'));
    assert_eq!(ui.status(), "removed device nas");
    let screen = ui.text();
    assert!(
        screen.contains("0 devices") && screen.contains("No devices saved yet"),
        "{screen}"
    );
    assert!(ui.app.selected().is_none());
}

#[tokio::test]
async fn help_and_details_are_popups_that_any_key_closes() {
    let mut ui = Ui::new(100, 24, &seeds());
    ui.key(KeyCode::Char('?'));
    let screen = ui.text();
    assert!(
        screen.contains("Keys") && screen.contains("Ctrl+S"),
        "{screen}"
    );
    assert!(
        screen.contains("d, Delete") && screen.contains("Backspace       in an empty Password")
    );
    assert!(
        !screen.contains("macmini.local"),
        "the popup covers the list"
    );
    assert!(ui.screen().last().unwrap().contains("any key closes"));
    ui.key(KeyCode::Char('?'));
    assert!(ui.text().contains("macmini.local:5900"));

    ui.key(KeyCode::Down);
    ui.key(KeyCode::Enter);
    let screen = ui.text();
    assert!(screen.contains("password set (never shown)"), "{screen}");
    assert!(
        screen.contains("address  192.168.1.10:5900")
            && screen.contains("test     not tested yet (t)")
    );
    assert!(!screen.contains("hunter2"));
    ui.key(KeyCode::Enter);
    assert!(!ui.text().contains("never shown"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn testing_a_device_shows_the_probe_in_the_status_line_while_keys_still_work() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    // Windows words its connection error at length; the status line must fit it.
    let mut ui = Ui::new(
        220,
        24,
        &[(
            "nas",
            Protocol::Vnc,
            "127.0.0.1",
            Some(address.port()),
            "",
            true,
        )],
    );
    ui.key(KeyCode::Char('t'));
    assert!(ui.status().starts_with("testing nas: "), "{}", ui.status());
    ui.key(KeyCode::Char('e'));
    assert!(ui.text().contains("Edit device"), "keys are still handled");
    ui.key(KeyCode::Esc);
    let deadline = Instant::now() + Duration::from_secs(10);
    while ui.app.testing().is_some() {
        assert!(Instant::now() < deadline, "the test did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
        ui.app.poll();
    }
    assert!(
        ui.status()
            .starts_with(&format!("nas: {address}: cannot connect:")),
        "{}",
        ui.status()
    );
    assert!(ui.status().ends_with("no screenshot taken"));
    assert!(ui.text().contains("probe failed"), "the report pops up");
}

#[tokio::test]
async fn small_terminals_lose_detail_but_never_panic() {
    for (width, height) in [(80u16, 6u16), (40, 5), (20, 5), (10, 4), (3, 3), (1, 1)] {
        let mut ui = Ui::new(width, height, &seeds());
        ui.screen();
        ui.key(KeyCode::Char('a'));
        ui.typed("nas");
        ui.screen();
        ui.key(KeyCode::Esc);
        ui.key(KeyCode::Esc);
        ui.key(KeyCode::Char('?'));
        ui.screen();
        ui.key(KeyCode::Enter);
        ui.key(KeyCode::Enter);
        ui.screen();
        ui.key(KeyCode::Enter);
        ui.key(KeyCode::Char('d'));
        ui.screen();
        ui.key(KeyCode::Char('n'));
        ui.key(KeyCode::Char('/'));
        ui.typed("nas");
        ui.screen();
        ui.key(KeyCode::Esc);
    }
}

//! The state behind the screens: what is listed and selected, what is being
//! edited and what the status line says. The drawing is in `ui.rs`.

use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use arc_store::{Device, DeviceStore, DeviceSummary};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tokio::runtime::Handle;

use crate::device_test::{TestEvent, TestReport, run};
use crate::form::{Form, FormEvent};

pub struct App {
    store: DeviceStore,
    devices: Vec<DeviceSummary>,
    /// Indices into `devices`, in list order, of the rows that pass the filter.
    visible: Vec<usize>,
    /// Index into `visible`.
    selected: usize,
    filter: String,
    mode: Mode,
    status: Status,
    /// The device being tested and the step it is on.
    testing: Option<Testing>,
    /// The last finished test.
    report: Option<TestReport>,
    events: Sender<TestEvent>,
    finished: Receiver<TestEvent>,
    runtime: Handle,
    /// Counts the redraws; turns the spinner.
    frames: usize,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Mode {
    #[default]
    List,
    /// Typing a filter.
    Filter,
    Form(Box<Form>),
    ConfirmRemove(String),
    Help,
    /// The selected device and its last test.
    Details,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Success,
    Error,
    Busy,
    Confirm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub kind: StatusKind,
    pub text: String,
}

impl Status {
    fn new(kind: StatusKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Testing {
    pub device: String,
    pub step: String,
    pub since: Instant,
}

/// Whether the filter picks `device`: each of its words appears somewhere in
/// the row (name, protocol, address, user name or a tag), whatever the case.
pub fn matches(device: &DeviceSummary, filter: &str) -> bool {
    let address = match device.port {
        Some(port) => format!("{}:{port}", device.host),
        None => device.host.clone(),
    };
    let row = format!(
        "{} {} {} {} {}",
        device.name,
        device.protocol,
        address,
        device.username.as_deref().unwrap_or_default(),
        device.tags.join(" "),
    )
    .to_lowercase();
    filter
        .split_whitespace()
        .all(|word| row.contains(&word.to_lowercase()))
}

impl App {
    pub fn new(store: DeviceStore, runtime: Handle) -> Self {
        let (events, finished) = channel();
        let devices = store.list();
        Self {
            visible: (0..devices.len()).collect(),
            store,
            devices,
            selected: 0,
            filter: String::new(),
            mode: Mode::List,
            status: Status::new(StatusKind::Info, ""),
            testing: None,
            report: None,
            events,
            finished,
            runtime,
            frames: 0,
        }
    }

    pub fn path(&self) -> &Path {
        self.store.path()
    }

    /// Every saved device, in name order.
    pub fn devices(&self) -> &[DeviceSummary] {
        &self.devices
    }

    /// The rows the list shows: indices into [`App::devices`].
    pub fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// Index into [`App::visible`].
    pub fn cursor(&self) -> usize {
        self.selected
    }

    pub fn selected(&self) -> Option<&DeviceSummary> {
        self.visible
            .get(self.selected)
            .and_then(|&index| self.devices.get(index))
    }

    pub fn device(&self, name: &str) -> Option<&Device> {
        self.store.get(name).ok()
    }

    /// The last test of `name`, when there was one.
    pub fn report_of(&self, name: &str) -> Option<&TestReport> {
        self.report.as_ref().filter(|report| report.device == name)
    }

    pub fn filter(&self) -> &str {
        &self.filter
    }

    pub fn mode(&self) -> &Mode {
        &self.mode
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    pub fn testing(&self) -> Option<&Testing> {
        self.testing.as_ref()
    }

    /// A device is being tested in the background.
    pub fn is_testing(&self) -> bool {
        self.testing.is_some()
    }

    pub fn frames(&self) -> usize {
        self.frames
    }

    /// Takes over what the test in the background reported since the last call.
    pub fn poll(&mut self) {
        self.frames = self.frames.wrapping_add(1);
        while let Ok(event) = self.finished.try_recv() {
            match event {
                TestEvent::Step { device, text } => {
                    if let Some(testing) = self.testing.as_mut().filter(|t| t.device == device) {
                        testing.step = text;
                    }
                }
                TestEvent::Finished(report) => {
                    self.testing = None;
                    self.finish(report);
                }
            }
        }
    }

    /// Handles a key press; `true` when the UI should quit.
    pub fn on_key(&mut self, key: KeyEvent) -> bool {
        let plain = key.modifiers.difference(KeyModifiers::SHIFT).is_empty();
        let ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl_c || (plain && key.code == KeyCode::Char('q') && self.mode == Mode::List) {
            return true;
        }
        self.mode = match std::mem::take(&mut self.mode) {
            Mode::List => self.list_key(key, plain),
            Mode::Filter => self.filter_key(key, plain),
            Mode::Form(form) => self.form_key(*form, key),
            Mode::ConfirmRemove(name) => {
                if key.code == KeyCode::Char('y') && plain {
                    self.remove(&name);
                }
                Mode::List
            }
            Mode::Help | Mode::Details => Mode::List,
        };
        false
    }

    fn list_key(&mut self, key: KeyEvent, plain: bool) -> Mode {
        match key.code {
            KeyCode::Char('?') if plain => return Mode::Help,
            KeyCode::Char('a') if plain => {
                self.status = Status::new(
                    StatusKind::Info,
                    "New device: Tab moves on, Ctrl+S or Enter saves, Esc cancels",
                );
                return Mode::Form(Box::new(Form::new()));
            }
            KeyCode::Char('e') if plain => return self.edit_selected(),
            KeyCode::Char('t') if plain => self.start_test(),
            KeyCode::Char('d') | KeyCode::Delete if plain => {
                if let Some(name) = self.selected_name() {
                    return Mode::ConfirmRemove(name.to_string());
                }
            }
            KeyCode::Char('/') if plain => return Mode::Filter,
            KeyCode::Char('r') if plain => self.reload(),
            KeyCode::Enter if plain => {
                if self.selected_name().is_some() {
                    return Mode::Details;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.select(self.selected.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.select(self.selected + 1),
            KeyCode::Home => self.select(0),
            KeyCode::End => self.select(self.visible.len().saturating_sub(1)),
            _ => {}
        }
        Mode::List
    }

    fn filter_key(&mut self, key: KeyEvent, plain: bool) -> Mode {
        match key.code {
            KeyCode::Esc => {
                self.filter.clear();
                self.refilter();
                return Mode::List;
            }
            KeyCode::Enter => return Mode::List,
            KeyCode::Backspace => {
                self.filter.pop();
                self.refilter();
            }
            KeyCode::Up => self.select(self.selected.saturating_sub(1)),
            KeyCode::Down => self.select(self.selected + 1),
            KeyCode::Char(c) if plain => {
                self.filter.push(c);
                self.refilter();
            }
            _ => {}
        }
        Mode::Filter
    }

    fn form_key(&mut self, mut form: Form, key: KeyEvent) -> Mode {
        match form.on_key(key) {
            FormEvent::None => Mode::Form(Box::new(form)),
            FormEvent::EscapeArmed => {
                self.status = Status::new(
                    StatusKind::Info,
                    "Press Esc again to discard what you typed",
                );
                Mode::Form(Box::new(form))
            }
            FormEvent::Cancel => {
                self.status = Status::new(StatusKind::Info, "Nothing saved");
                Mode::List
            }
            FormEvent::Save => match self.save(&form) {
                Ok(()) => Mode::List,
                Err(message) => {
                    self.status = Status::new(StatusKind::Error, message);
                    Mode::Form(Box::new(form))
                }
            },
        }
    }

    fn selected_name(&self) -> Option<&str> {
        self.selected().map(|device| device.name.as_str())
    }

    fn select(&mut self, index: usize) {
        self.selected = index.min(self.visible.len().saturating_sub(1));
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.visible
            .iter()
            .position(|&index| self.devices[index].name == name)
    }

    /// Reads the devices back from the store, keeping the selection on the same one.
    fn refresh(&mut self) {
        let current = self.selected_name().map(str::to_string);
        self.devices = self.store.list();
        self.show(current);
    }

    /// Applies the filter, keeping the selection on the same device.
    fn refilter(&mut self) {
        let current = self.selected_name().map(str::to_string);
        self.show(current);
    }

    /// Lists the devices that pass the filter and selects `current` in it.
    fn show(&mut self, current: Option<String>) {
        self.visible = (0..self.devices.len())
            .filter(|&index| matches(&self.devices[index], &self.filter))
            .collect();
        self.selected = current
            .as_deref()
            .and_then(|name| self.position(name))
            .unwrap_or(0);
        self.select(self.selected);
    }

    fn edit_selected(&mut self) -> Mode {
        let Some(name) = self.selected_name().map(str::to_string) else {
            return Mode::List;
        };
        let Ok(device) = self.store.get(&name) else {
            return Mode::List;
        };
        let status = Status::new(
            StatusKind::Info,
            format!(
                "Editing {}: the name stays; the password is kept unless you change it",
                device.name
            ),
        );
        self.status = status;
        Mode::Form(Box::new(Form::from_device(device)))
    }

    fn save(&mut self, form: &Form) -> Result<(), String> {
        let name = form.name.value.trim();
        if form.original.is_none() && self.devices.iter().any(|device| device.name == name) {
            return Err(format!(
                "device {name} is already saved; press e to edit it"
            ));
        }
        let previous = form
            .original
            .as_deref()
            .and_then(|name| self.store.get(name).ok());
        let device = form.to_device(previous)?;
        let name = device.name.clone();
        self.store
            .upsert(device)
            .map_err(|error| error.to_string())?;
        self.status = Status::new(
            StatusKind::Success,
            format!("saved device {name} in {}", self.store.path().display()),
        );
        self.filter.clear();
        self.refresh();
        self.selected = self.position(&name).unwrap_or(0);
        Ok(())
    }

    fn remove(&mut self, name: &str) {
        match self.store.remove(name) {
            Ok(true) => {
                if self
                    .report
                    .as_ref()
                    .is_some_and(|report| report.device == name)
                {
                    self.report = None;
                }
                self.status = Status::new(StatusKind::Success, format!("removed device {name}"));
            }
            Ok(false) => {
                self.status = Status::new(StatusKind::Error, format!("device {name} is not saved"))
            }
            Err(error) => self.status = Status::new(StatusKind::Error, error.to_string()),
        }
        self.refresh();
    }

    fn reload(&mut self) {
        match DeviceStore::open_default() {
            Ok(store) => {
                self.store = store;
                self.report = None;
                self.refresh();
                self.status = Status::new(
                    StatusKind::Success,
                    format!(
                        "reloaded {} devices from {}",
                        self.devices.len(),
                        self.store.path().display()
                    ),
                );
            }
            Err(error) => self.status = Status::new(StatusKind::Error, error.to_string()),
        }
    }

    fn start_test(&mut self) {
        // One test at a time: the status line follows the one that runs.
        if self.testing.is_some() {
            return;
        }
        let Some(device) = self
            .selected_name()
            .and_then(|name| self.store.get(name).ok())
            .cloned()
        else {
            return;
        };
        self.testing = Some(Testing {
            device: device.name.clone(),
            step: String::new(),
            since: Instant::now(),
        });
        self.runtime.spawn(run(device, self.events.clone()));
    }

    fn finish(&mut self, report: TestReport) {
        let kind = if report.screenshot.is_ok() {
            StatusKind::Success
        } else {
            StatusKind::Error
        };
        self.status = Status::new(kind, report.summary());
        // The whole report pops up unless something is being typed.
        if let Some(index) = self.position(&report.device)
            && matches!(self.mode, Mode::List | Mode::Details)
        {
            self.selected = index;
            self.mode = Mode::Details;
        }
        self.report = Some(report);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use arc_core::Protocol;

    fn summary(name: &str, host: &str, user: Option<&str>, tags: &[&str]) -> DeviceSummary {
        DeviceSummary {
            name: name.into(),
            protocol: Protocol::Vnc,
            host: host.into(),
            port: Some(5900),
            username: user.map(str::to_string),
            has_password: true,
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
        }
    }

    #[test]
    fn the_filter_matches_words_anywhere_in_the_row_whatever_the_case() {
        let nas = summary("nas", "192.168.1.10", Some("alice"), &["lab", "Home"]);
        assert!(matches(&nas, ""));
        assert!(matches(&nas, "   "));
        assert!(matches(&nas, "NAS"));
        assert!(matches(&nas, "vnc"));
        assert!(matches(&nas, "1.1"));
        assert!(matches(&nas, ":5900"));
        assert!(matches(&nas, "Alice"));
        assert!(matches(&nas, "home"));
        assert!(matches(&nas, "LAB alice 168"));
        assert!(!matches(&nas, "ard"));
        assert!(!matches(&nas, "nas rdp"));
    }
}

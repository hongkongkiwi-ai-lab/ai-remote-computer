//! `arc-devices`: a terminal UI for the devices `arc` saves.
//!
//! It lists the devices of the same encrypted store as `arc devices`, in the
//! same configuration directory (`ARC_CONFIG_DIR` and the same master key), and
//! adds, edits, tests and removes them with the keyboard. Nothing in it needs a
//! mouse, and no password is ever shown.
//!
//! Keys: the arrows move, `a` adds, `e` edits, `t` tests (the `arc probe`
//! report, then one screenshot), `d` removes, `/` filters, `Enter` shows the
//! details, `?` lists every key and `q` quits.

mod app;
mod device_test;
mod form;
mod probe;
#[cfg(test)]
mod tests;
mod ui;

use std::io::{self, IsTerminal};
use std::process::ExitCode;
use std::time::Duration;

use arc_store::DeviceStore;
use clap::Parser;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyEventKind};

use crate::app::App;

/// Redraws this often while a test runs, so the spinner turns and keys are read.
const TICK: Duration = Duration::from_millis(100);
/// Looks for terminal events now and then when nothing else wakes the loop.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(
    name = "arc-devices",
    version,
    about = "Terminal UI for the devices saved by `arc`"
)]
struct Cli {}

fn main() -> ExitCode {
    Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => return fail(format!("cannot start the async runtime: {error}")),
    };
    // Before the screen changes: resolving the master key may prompt.
    match DeviceStore::open_default() {
        Ok(store) => run(store, runtime.handle().clone()),
        Err(error) => fail(format!("cannot open the device store: {error}")),
    }
}

fn fail(message: String) -> ExitCode {
    eprintln!("arc-devices: {message}");
    ExitCode::FAILURE
}

fn run(store: DeviceStore, runtime: tokio::runtime::Handle) -> ExitCode {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return fail("needs a terminal for its input and output".into());
    }
    let mut app = App::new(store, runtime);
    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(error) => return fail(format!("cannot start the terminal UI: {error}")),
    };
    let result = event_loop(&mut terminal, &mut app);
    ratatui::restore();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(format!("lost the terminal: {error}")),
    }
}

fn event_loop(terminal: &mut DefaultTerminal, app: &mut App) -> io::Result<()> {
    loop {
        app.poll();
        terminal.draw(|frame| ui::draw(app, frame))?;
        if event::poll(if app.is_testing() { TICK } else { IDLE })?
            && let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
            && app.on_key(key)
        {
            return Ok(());
        }
    }
}

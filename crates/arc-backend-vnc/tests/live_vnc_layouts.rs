//! Typing under non-US keyboard layouts, against the fixture in
//! `tests/fixtures/vnc-layouts`:
//!
//! ```sh
//! docker build -t arc-test-vnc-layouts tests/fixtures/vnc-layouts
//! docker run -d --rm -p 5960:5960 -p 5961:5961 -p 5962:5962 -p 5963:5963 arc-test-vnc-layouts
//! ARC_TEST_VNC_LAYOUTS=de=127.0.0.1:5960,fr=127.0.0.1:5961,jp=127.0.0.1:5963 \
//!   cargo test -p arc-backend-vnc --test live_vnc_layouts -- --ignored --nocapture
//! ```
//!
//! The fixture serves four Xvfb desktops, each with a terminal and an x11vnc
//! that works through the key table of one layout: German (`de`) on 5960,
//! French (`fr`) on 5961, Russian (`ru`) on 5962 and Japanese (`jp`) on 5963.
//! The password is `vncpass`, or `ARC_TEST_VNC_LAYOUTS_PASSWORD`.
//!
//! Russian is a known server limit and is not part of the CI run: x11vnc does
//! not deliver Unicode keysyms typed under its Russian keymap to the terminal,
//! so the text never reaches the clipboard. The fixture still starts it so the
//! limit can be reproduced by adding `ru=127.0.0.1:5962` to the list.
//!
//! `arc` sends text as keysyms and leaves it to the server to find the key, so
//! the remote layout must not matter. The test types; it does not look at the
//! screen. For every entry of `ARC_TEST_VNC_LAYOUTS` (`layout=host:port`) it
//! checks two things, each read back through the session clipboard:
//!
//! * `cliphex`, the fixture's `xclip` wrapper, receives `Grüße été 日本語 привет`
//!   as typed and puts its bytes on the clipboard as hex, so that the way back
//!   does not depend on how a server encodes a selection: x11vnc sends UTF-8 in
//!   the classic cut text, which `arc` reads as Latin-1;
//! * `ctrl+u` discards a line: typed into the same `cliphex` input between two
//!   markers, it must leave the second marker alone.
//!
//! That every desktop really runs under its layout is checked when the fixture
//! starts (`tests/fixtures/vnc-layouts/start.sh`).
//!
//! `ARC_TEST_SHOT_DIR`, when set, receives a screenshot of every layout.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_vnc::VncFactory;
use arc_core::backend::{BackendRegistry, ClipboardOp};
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
    SessionManager, SessionState,
};

const TEXT: &str = "Grüße été 日本語 привет";
const DISCARDED: &str = "ctrl-u-did-not-clear-this-line-";
const KEPT: &str = "cleared-by-ctrl-u";
/// x11vnc passes a selection on only once the client is 15 seconds old.
const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(30);

fn sample_colours(frame: &Frame) -> usize {
    (0..frame.width)
        .step_by(37)
        .flat_map(|x| (0..frame.height).step_by(23).map(move |y| (x, y)))
        .filter_map(|(x, y)| frame.pixel(x, y))
        .map(|p| [p[0], p[1], p[2]])
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// A text for a failure message: quoted and escaped, so that an invisible
/// character shows, followed by its bytes in hex.
fn show(text: &str) -> String {
    let hex = text
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>();
    format!("{text:?} [{}]", hex.join(" "))
}

fn click() -> Command {
    Command::Click {
        x: Some(120),
        y: Some(160),
        button: None,
        count: None,
    }
}

fn typing(text: &str) -> Command {
    Command::Type { text: text.into() }
}

fn hotkey(key: &str) -> Command {
    Command::Hotkey {
        keys: vec!["ctrl".parse().unwrap(), key.parse().unwrap()],
    }
}

/// The commands that hand `typed` to `cliphex`: the first Ctrl+D gives the line
/// to `xclip`, the second ends its input.
fn into_clipboard(typed: Vec<Command>) -> Vec<Command> {
    let mut commands = vec![click(), typing("cliphex\n")];
    commands.extend(typed);
    commands.push(hotkey("d"));
    commands.push(hotkey("d"));
    commands
}

/// The text behind the hex `cliphex` puts on the clipboard.
fn from_hex(hex: &str) -> Result<String, String> {
    let digits = hex.trim();
    if digits.is_empty()
        || !digits.len().is_multiple_of(2)
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(format!(
            "the clipboard holds {}, which is not hex",
            show(hex)
        ));
    }
    let bytes = digits
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Sends `commands` into the terminal and returns the text the clipboard
/// holds afterwards, decoded from the hex the fixture writes to it.
async fn clipboard_after(
    session: &SessionHandle,
    commands: Vec<Command>,
) -> Result<String, String> {
    // An empty clipboard is what x11vnc sends first; no command here makes one.
    let read = || async {
        session
            .clipboard(ClipboardOp::Get)
            .await
            .map(|text| text.filter(|text| !text.is_empty()))
            .map_err(|error| format!("reading the clipboard: {error}"))
    };
    let before = read().await?;
    session
        .input(
            &commands,
            &InputOptions {
                wait_settle_ms: Some(500),
                ..InputOptions::default()
            },
        )
        .await
        .map_err(|error| format!("typing: {error}"))?;
    // Until the remote copy arrives this reads the previous text.
    let deadline = tokio::time::Instant::now() + CLIPBOARD_TIMEOUT;
    loop {
        let last = read().await?;
        if last != before {
            return from_hex(last.as_deref().unwrap_or(""));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "the clipboard still reads {} {} s after typing",
                show(last.as_deref().unwrap_or("")),
                CLIPBOARD_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn text_comes_back(session: &SessionHandle) -> Result<(), String> {
    let received = clipboard_after(session, into_clipboard(vec![typing(TEXT)])).await?;
    if received == TEXT {
        println!("the clipboard received {}", show(&received));
        Ok(())
    } else {
        Err(format!(
            "received {}, expected {}",
            show(&received),
            show(TEXT)
        ))
    }
}

async fn shortcut_discards_the_line(session: &SessionHandle) -> Result<(), String> {
    // Should ctrl+u leave the line, both markers reach the clipboard.
    let typed = vec![typing(DISCARDED), hotkey("u"), typing(KEPT)];
    let received = clipboard_after(session, into_clipboard(typed)).await?;
    if received == KEPT {
        println!("ctrl+u discarded the line: the clipboard received {received:?}");
        Ok(())
    } else {
        Err(format!(
            "received {}, expected {}",
            show(&received),
            show(KEPT)
        ))
    }
}

/// Waits until the desktop shows more than a couple of colours.
async fn desktop_colours(session: &SessionHandle) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let Capture::Image(shot) = session
            .screenshot(&ScreenshotOptions {
                max_width: Some(640),
                ..ScreenshotOptions::default()
            })
            .await
            .unwrap()
        else {
            panic!("expected an image")
        };
        let colours = sample_colours(&shot.frame);
        if colours >= 3 || tokio::time::Instant::now() >= deadline {
            return colours;
        }
        let _ = session
            .wait_for_change(Duration::from_secs(2), None)
            .await
            .unwrap();
    }
}

async fn check_layout(layout: &str, address: &str, password: &str) -> Vec<String> {
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_VNC_LAYOUTS entries are layout=host:port");
    let mut endpoint = Endpoint::new(Protocol::Vnc, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.password = (!password.is_empty()).then(|| SecretString::new(password));

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(VncFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));
    let session = tokio::time::timeout(Duration::from_secs(60), sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    println!(
        "connected to {layout} at {address}: {}",
        session.summary().backend
    );

    // Until the terminal is drawn, typed keys have no window to go to.
    let colours = desktop_colours(&session).await;
    if let Some(dir) = std::env::var_os("ARC_TEST_SHOT_DIR") {
        let _ = std::fs::create_dir_all(&dir);
        let png = arc_core::image::encode_png(&session.frame().unwrap()).unwrap();
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("{layout}.png")),
            png,
        );
    }

    let mut failures = Vec::new();
    let mut record = |what: &str, outcome: Result<(), String>| match outcome {
        Ok(()) => println!("ok: {layout}: {what}"),
        Err(message) => {
            println!("FAILED: {layout}: {what}: {message}");
            failures.push(format!("{layout}: {what}: {message}"));
        }
    };
    if colours < 3 {
        record(
            "the desktop is drawn",
            Err(format!("found {colours} sampled colours in 30 s")),
        );
    } else {
        record(
            "the text comes back unchanged",
            text_comes_back(&session).await,
        );
        record(
            "ctrl+u discards the line",
            shortcut_discards_the_line(&session).await,
        );
    }
    sessions.close(&session.id).await.unwrap();
    assert_eq!(session.state(), SessionState::Disconnected);
    failures
}

#[tokio::test]
#[ignore = "needs the layout fixtures; see the module documentation"]
async fn live_vnc_types_non_us_text_under_every_layout() {
    let addresses = std::env::var("ARC_TEST_VNC_LAYOUTS")
        .expect("set ARC_TEST_VNC_LAYOUTS=de=host:port,fr=host:port,ru=host:port,jp=host:port");
    let password =
        std::env::var("ARC_TEST_VNC_LAYOUTS_PASSWORD").unwrap_or_else(|_| "vncpass".into());

    let mut failures = Vec::new();
    for entry in addresses
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let Some((layout, address)) = entry.split_once('=') else {
            panic!("ARC_TEST_VNC_LAYOUTS entries are layout=host:port, got {entry:?}")
        };
        failures.extend(check_layout(layout, address, &password).await);
    }
    assert!(
        failures.is_empty(),
        "{} check(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

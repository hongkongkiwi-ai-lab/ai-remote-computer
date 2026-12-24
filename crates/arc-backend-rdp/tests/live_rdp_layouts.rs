//! Typing under a non-US keyboard layout over RDP, against the fixture in
//! `tests/fixtures/rdp-layouts`:
//!
//! ```sh
//! docker build -t arc-test-rdp-layouts tests/fixtures/rdp-layouts
//! docker run -d --rm -p 3395:3389 arc-test-rdp-layouts
//! ARC_TEST_RDP_LAYOUT=127.0.0.1:3395 cargo test -p arc-backend-rdp --test live_rdp_layouts -- --ignored --nocapture
//! ```
//!
//! xrdp starts an Xorg session for `tester` with a terminal under the German
//! keyboard layout. The password is `rdppass` and the user `tester`, or
//! `ARC_TEST_RDP_LAYOUT_PASSWORD` and `ARC_TEST_RDP_LAYOUT_USER`.
//!
//! `arc` sends text as Unicode key events, so the remote layout must not matter
//! for text. The test runs against the same server twice, without the `layout`
//! option and with `layout=0x0407`, the KLID of Germany, which only changes
//! what `arc` tells the server. Each run types; it does not look at the screen.
//! After the first clipboard write (see below), three things are read back
//! through the session clipboard:
//!
//! * the session is under the German layout: `setxkbmap -query` names it;
//! * `printf '%s' '<text>' | xclip -selection clipboard`, with German text
//!   (umlauts and `ß`), comes back unchanged;
//! * a line is discarded with `ctrl+u`, so that only the command typed after it
//!   runs: the key goes out as a US scan code whatever the layout.
//!
//! xrdp resolves Unicode key events through the session keymap and drops
//! characters the keymap cannot produce directly; a live run lost `é` (a dead
//! key on a German keyboard) and Japanese and Cyrillic characters. Windows
//! inserts Unicode events directly. The test therefore types text the German
//! keymap can produce.
//!
//! xrdp forwards the remote clipboard only after the client has announced its
//! own, so every run writes a fixed text first.
//!
//! `ARC_TEST_RDP_SHOT_DIR`, when set, receives a screenshot of every run.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_rdp::RdpFactory;
use arc_core::backend::{BackendRegistry, ClipboardOp};
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
    SessionManager, SessionState,
};

const TEXT: &str = "Grüße aus Köln: Äpfel, Öl, Übung, Straße";
const DISCARDED: &str = "ctrl-u-did-not-clear-this-line-";
const KEPT: &str = "cleared-by-ctrl-u";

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

fn into_terminal(commands: Vec<Command>) -> Vec<Command> {
    let mut all = vec![Command::Click {
        x: Some(300),
        y: Some(300),
        button: None,
        count: None,
    }];
    all.extend(commands);
    all
}

fn typing(text: &str) -> Command {
    Command::Type { text: text.into() }
}

/// Sends `commands` into the terminal and returns the next clipboard text.
async fn clipboard_after(
    session: &SessionHandle,
    commands: Vec<Command>,
) -> Result<String, String> {
    let read = || async {
        session
            .clipboard(ClipboardOp::Get)
            .await
            .map_err(|error| format!("reading the clipboard: {error}"))
    };
    let before = read().await?;
    session
        .input(
            &into_terminal(commands),
            &InputOptions {
                wait_settle_ms: Some(500),
                ..InputOptions::default()
            },
        )
        .await
        .map_err(|error| format!("typing: {error}"))?;
    // Until the remote copy arrives this reads the previous text.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let last = read().await?;
        if last != before {
            return Ok(last.unwrap_or_default());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "the clipboard still reads {} 15 s after typing",
                show(last.as_deref().unwrap_or(""))
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn session_is_german(session: &SessionHandle) -> Result<(), String> {
    let query = clipboard_after(
        session,
        vec![typing("setxkbmap -query | xclip -selection clipboard\n")],
    )
    .await?;
    let layout = query
        .lines()
        .find_map(|line| line.trim().strip_prefix("layout:"))
        .map(str::trim);
    if layout == Some("de") {
        println!("setxkbmap -query says {query:?}");
        Ok(())
    } else {
        Err(format!(
            "setxkbmap -query does not name the German layout: the clipboard reads {}",
            show(&query)
        ))
    }
}

async fn text_comes_back(session: &SessionHandle) -> Result<(), String> {
    let received = clipboard_after(
        session,
        vec![typing(&format!(
            "printf '%s' '{TEXT}' | xclip -selection clipboard\n"
        ))],
    )
    .await?;
    if received == TEXT {
        println!("received {}", show(&received));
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
    // Should ctrl+u leave the line, both commands run and the clipboard names it.
    let typed = vec![
        typing(&format!("echo {DISCARDED}")),
        Command::Hotkey {
            keys: vec!["ctrl".parse().unwrap(), "u".parse().unwrap()],
        },
        typing(&format!(
            "printf '%s' '{KEPT}' | xclip -selection clipboard\n"
        )),
    ];
    let received = clipboard_after(session, typed).await?;
    if received == KEPT {
        println!("ctrl+u discarded the line: received {received:?}");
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

async fn check(
    label: &str,
    options: &[(&str, &str)],
    address: &str,
    username: &str,
    password: &str,
) -> Vec<String> {
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_RDP_LAYOUT must be host:port");
    let mut endpoint = Endpoint::new(Protocol::Rdp, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.username = Some(username.into());
    endpoint.password = Some(SecretString::new(password));
    for (key, value) in options {
        endpoint
            .options
            .insert((*key).to_string(), (*value).to_string());
    }

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(RdpFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));
    let session = tokio::time::timeout(Duration::from_secs(60), sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    println!("connected with {label}: {}", session.summary().backend);

    // Until the terminal is drawn, typed keys have no window to go to.
    let colours = desktop_colours(&session).await;

    let mut failures = Vec::new();
    let mut record = |what: &str, outcome: Result<(), String>| match outcome {
        Ok(()) => println!("ok: {label}: {what}"),
        Err(message) => {
            println!("FAILED: {label}: {what}: {message}");
            failures.push(format!("{label}: {what}: {message}"));
        }
    };
    if colours < 3 {
        record(
            "the desktop is drawn",
            Err(format!("found {colours} sampled colours in 30 s")),
        );
    } else {
        // xrdp forwards the remote clipboard only once the client has announced
        // its own, which arc does with the first write.
        record(
            "the clipboard is announced to the server",
            session
                .clipboard(ClipboardOp::Set {
                    text: "arc-layout-test".into(),
                })
                .await
                .map(|_| ())
                .map_err(|error| format!("writing the clipboard: {error}")),
        );
        record(
            "the session is under the German layout",
            session_is_german(&session).await,
        );
        record(
            "the text comes back unchanged",
            text_comes_back(&session).await,
        );
        record(
            "ctrl+u discards the line",
            shortcut_discards_the_line(&session).await,
        );
    }
    if let Some(dir) = std::env::var_os("ARC_TEST_RDP_SHOT_DIR") {
        let _ = std::fs::create_dir_all(&dir);
        let png = arc_core::image::encode_png(&session.frame().unwrap()).unwrap();
        let name = label.replace([' ', '='], "_");
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{name}.png")), png);
    }
    sessions.close(&session.id).await.unwrap();
    assert_eq!(session.state(), SessionState::Disconnected);
    failures
}

#[tokio::test]
#[ignore = "needs the layout fixture; see the module documentation"]
async fn live_rdp_types_non_us_text_under_a_german_layout() {
    let address = std::env::var("ARC_TEST_RDP_LAYOUT").expect("set ARC_TEST_RDP_LAYOUT=host:port");
    let username = std::env::var("ARC_TEST_RDP_LAYOUT_USER").unwrap_or_else(|_| "tester".into());
    let password =
        std::env::var("ARC_TEST_RDP_LAYOUT_PASSWORD").unwrap_or_else(|_| "rdppass".into());

    let mut failures = Vec::new();
    for (label, options) in [
        ("no layout option", vec![]),
        ("layout=0x0407", vec![("layout", "0x0407")]),
    ] {
        failures.extend(check(label, &options, &address, &username, &password).await);
    }
    assert!(
        failures.is_empty(),
        "{} check(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

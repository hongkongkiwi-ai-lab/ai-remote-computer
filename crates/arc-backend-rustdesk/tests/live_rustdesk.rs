//! Live test against real RustDesk software, through the session API an agent
//! uses: the open-source RustDesk client as a controlled endpoint, the
//! official rendezvous and relay servers, and the `headless-client` sidecar
//! from the public image.
//!
//! ```sh
//! docker run -d --rm --name arc-test-rustdesk-hbbs --network host rustdesk/rustdesk-server:1.1.16 hbbs -r 127.0.0.1:21117
//! docker run -d --rm --name arc-test-rustdesk-hbbr --network host rustdesk/rustdesk-server:1.1.16 hbbr
//! key=$(docker logs arc-test-rustdesk-hbbs 2>&1 | sed -n 's/.*Key: //p' | tail -1)
//! docker build -t arc-test-rustdesk tests/fixtures/rustdesk
//! docker run -d --rm --name arc-test-rustdesk --network host -e ARC_RUSTDESK_KEY="$key" arc-test-rustdesk
//! id=$(docker logs arc-test-rustdesk-hbbs 2>&1 | sed -n 's/.*update_pk \([0-9]*\) .*/\1/p' | tail -1)
//! ARC_TEST_RUSTDESK_ID="$id" ARC_TEST_RUSTDESK_PASSWORD=rustdeskpass ARC_TEST_RUSTDESK_SERVER=127.0.0.1:21116 \
//!   ARC_TEST_RUSTDESK_KEY="$key" ARC_RUSTDESK_CLIENT="$PWD/tests/fixtures/rustdesk/sidecar-docker.sh" \
//!   cargo test -p arc-backend-rustdesk --test live_rustdesk -- --ignored --nocapture
//! ```
//!
//! `.github/workflows/live-rustdesk.yml` runs exactly that on an Ubuntu runner.
//! `ARC_TEST_RUSTDESK_ID` is the endpoint's ID, `ARC_TEST_RUSTDESK_PASSWORD`
//! its permanent password, `ARC_TEST_RUSTDESK_SERVER` the rendezvous server as
//! `host:port`, `ARC_TEST_RUSTDESK_KEY` the server's public key and
//! `ARC_RUSTDESK_CLIENT` the sidecar executable. The sidecar is a Linux
//! binary that makes each screenshot by running `ffmpeg`, so it runs in its
//! image through `tests/fixtures/rustdesk/sidecar-docker.sh` everywhere; the
//! path is absolute because cargo runs the test from the crate's directory.
//!
//! The endpoint shows a terminal on a blue root, 1280x800. The test waits for
//! that desktop, types a command into the terminal and waits for the screen to
//! change, clears the terminal with Ctrl+L, and ends with a wrong password,
//! which must be an authentication failure rather than a session that waits
//! for one. `ARC_TEST_RUSTDESK_SHOT_DIR`, when set, receives a PNG of the
//! session at each step.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_rustdesk::RustdeskFactory;
use arc_core::backend::{BackendFactory, BackendRegistry};
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Error, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
    SessionManager, SessionState,
};

/// The screen of `tests/fixtures/rustdesk`, and the interior of its terminal
/// window (`xterm -geometry 100x30+0+0`), without the black border.
const SCREEN: (u32, u32) = (1280, 800);
const TERMINAL_X: std::ops::Range<u32> = 4..600;
const TERMINAL_Y: std::ops::Range<u32> = 4..390;

fn sample_colours(frame: &Frame) -> usize {
    (0..frame.width)
        .step_by(37)
        .flat_map(|x| (0..frame.height).step_by(23).map(move |y| (x, y)))
        .filter_map(|(x, y)| frame.pixel(x, y))
        .map(|p| [p[0], p[1], p[2]])
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// Lines of text in the terminal: runs of consecutive rows with a dark pixel
/// on the white background. The cursor sits on the prompt's line, so it adds
/// none; a typed command, its output and the new prompt make three.
fn text_lines(frame: &Frame) -> usize {
    let mut lines = 0;
    let mut dark_row = false;
    for y in TERMINAL_Y.clone() {
        let dark = TERMINAL_X.clone().any(|x| {
            frame
                .pixel(x, y)
                .is_some_and(|p| p[..3].iter().all(|c| *c < 128))
        });
        lines += usize::from(dark && !dark_row);
        dark_row = dark;
    }
    lines
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn endpoint(id: &str, password: &str) -> Endpoint {
    let mut endpoint = Endpoint::new(Protocol::Rustdesk, id);
    endpoint.password = (!password.is_empty()).then(|| SecretString::new(password));
    endpoint
        .options
        .insert("server".into(), env("ARC_TEST_RUSTDESK_SERVER"));
    // The public key of the rendezvous server; without it the sidecar sends no key.
    let key = std::env::var("ARC_TEST_RUSTDESK_KEY").unwrap_or_default();
    if !key.is_empty() {
        endpoint.options.insert("key".into(), key);
    }
    endpoint
}

/// With `ARC_TEST_RUSTDESK_SHOT_DIR` set, saves the frame there as `<name>.png`.
fn save_shot(frame: &Frame, name: &str) {
    let Ok(dir) = std::env::var("ARC_TEST_RUSTDESK_SHOT_DIR") else {
        return;
    };
    let png = arc_core::image::encode_png(frame).expect("a PNG");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{name}.png")), png);
}

/// Takes screenshots until the desktop is drawn and returns it. The sidecar
/// has no push channel, so each screenshot is a fresh request.
async fn wait_for_desktop(session: &SessionHandle) -> Frame {
    let first = sample_colours(&session.frame().expect("a frame from connecting"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let frame = session.fresh_frame().await.unwrap();
        assert!(
            (frame.width, frame.height) == SCREEN,
            "the frame has the fixture's screen size, got {}x{}",
            frame.width,
            frame.height
        );
        let colours = sample_colours(&frame);
        if colours >= 3 || tokio::time::Instant::now() >= deadline {
            println!(
                "desktop: {}x{}, {} sampled colours, {} right after connecting",
                frame.width, frame.height, colours, first
            );
            assert!(
                colours >= 3,
                "the desktop should show a terminal on a blue root, found {colours} sampled colours"
            );
            return frame;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Sends `commands` and returns the first screenshot for which `done` holds.
/// The sidecar shows the frame it decoded last, so the first frames after an
/// input can show its effect only partly.
async fn send_and_wait(
    session: &SessionHandle,
    commands: &[Command],
    done: impl Fn(&Frame) -> bool,
) -> Frame {
    session
        .input(
            commands,
            &InputOptions {
                wait_settle_ms: Some(500),
                ..InputOptions::default()
            },
        )
        .await
        .expect("send input");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let frame = session.fresh_frame().await.unwrap();
        if done(&frame) || tokio::time::Instant::now() >= deadline {
            return frame;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// With a refused login the sidecar stays in `awaiting_accept` and reports
/// `login_error`, so a wrong password must end the attempt as an
/// authentication failure.
async fn wrong_password_is_auth_failed(endpoint: &Endpoint) {
    let mut wrong = endpoint.clone();
    wrong.password = Some(SecretString::new("not-the-password"));
    let backend = RustdeskFactory
        .create(&wrong)
        .await
        .expect("a RustDesk backend");
    let error = tokio::time::timeout(Duration::from_secs(60), backend.connect())
        .await
        .expect("a wrong password ends the connection attempt")
        .expect_err("a wrong password must not connect");
    let reported = format!("{error:?}");
    println!("wrong password: {error}");
    assert!(
        matches!(error, Error::AuthFailed(_)),
        "a wrong password is an authentication failure, got {error:?}"
    );
    assert!(reported.contains("Wrong Password"), "{error}");
    assert!(
        !reported.contains("not-the-password"),
        "the password stays out of the error: {error:?}"
    );
}

#[tokio::test]
#[ignore = "needs the Docker fixtures and the sidecar; see the module documentation"]
async fn live_rustdesk_shows_the_desktop_and_accepts_typing() {
    let id = env("ARC_TEST_RUSTDESK_ID");
    let password = env("ARC_TEST_RUSTDESK_PASSWORD");

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(RustdeskFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));
    let session = tokio::time::timeout(
        Duration::from_secs(90),
        sessions.connect(endpoint(&id, &password)),
    )
    .await
    .expect("connects in time")
    .expect("connect");
    println!("connected: {}", session.summary().backend);

    let displays = session.displays().await.unwrap();
    println!("displays: {displays:?}");
    assert_eq!(displays.len(), 1, "the endpoint has one screen");
    assert_eq!((displays[0].width, displays[0].height), SCREEN);

    let desktop = wait_for_desktop(&session).await;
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
    assert_eq!((shot.width, shot.height), (640, 400));
    save_shot(&desktop, "desktop");

    // The command line, its output and the new prompt add two lines of text.
    let before = text_lines(&desktop);
    let typed = send_and_wait(
        &session,
        &[
            Command::Click {
                x: Some(300),
                y: Some(300),
                button: None,
                count: None,
            },
            Command::Type {
                text: "echo arc-rustdesk-live-42\n".into(),
            },
        ],
        |frame| text_lines(frame) >= before + 2,
    )
    .await;
    let after = text_lines(&typed);
    let diff = arc_core::image::diff(&desktop, &typed);
    println!(
        "after typing: {:.2}% of the pixels changed, bounds {:?}; lines of text {before} -> {after}",
        diff.changed_ratio * 100.0,
        diff.bounds
    );
    assert!(
        diff.changed_ratio > 0.0001,
        "typing should change the screen: {:?}",
        diff.bounds
    );
    assert!(
        after >= before + 2,
        "the typed command, its output and the new prompt should add two lines of text"
    );
    save_shot(&typed, "typed");

    // Named keys go through key down/up events: Ctrl+L clears the terminal.
    let cleared = send_and_wait(
        &session,
        &[Command::Hotkey {
            keys: vec!["ctrl".parse().unwrap(), "l".parse().unwrap()],
        }],
        |frame| text_lines(frame) == 1,
    )
    .await;
    let lines = text_lines(&cleared);
    println!("after Ctrl+L: lines of text {lines}");
    assert!(
        lines == 1,
        "Ctrl+L should clear the terminal down to the prompt: {lines} lines of text left, {after} before"
    );
    save_shot(&cleared, "cleared");

    sessions.close(&session.id).await.unwrap();
    assert_eq!(session.state(), SessionState::Disconnected);
    assert!(sessions.list().is_empty());

    wrong_password_is_auth_failed(&endpoint(&id, &password)).await;
}

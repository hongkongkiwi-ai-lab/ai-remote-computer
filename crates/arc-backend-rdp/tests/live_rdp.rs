//! Live test against a real RDP server (xrdp 0.10), through the session API an
//! agent uses:
//!
//! ```sh
//! docker build -t arc-test-rdp tests/fixtures/rdp
//! docker run -d --rm -p 3390:3389 arc-test-rdp
//! ARC_TEST_RDP=127.0.0.1:3390 ARC_TEST_RDP_PASSWORD=rdppass cargo test -p arc-backend-rdp --test live_rdp -- --ignored --nocapture
//! ```
//!
//! xrdp starts an Xorg session for `tester` with a terminal on a blue root.
//! The test waits for the desktop, then types into the terminal with Unicode
//! key events, waits for the screen to change and clears it with a hotkey.
//!
//! xrdp negotiates TLS security only and does not implement NLA (CredSSP), and
//! after a wrong password it shows an error dialog and keeps the session, which
//! `arc` cannot tell apart without OCR. The NLA path runs on Windows:
//! `.github/workflows/live-windows.yml` enables Remote Desktop with Network
//! Level Authentication on a `windows-2022` runner, opens a maximized Notepad
//! in a throwaway user's new session and runs this test with
//! `ARC_TEST_RDP_EXPECT=nla`. That run checks that the server selects CredSSP
//! and refuses TLS-only clients, that text pasted and typed into Notepad comes
//! back through the session clipboard, and that a wrong password is
//! `AuthFailed`. `ARC_TEST_RDP_SHOT_DIR`, when set, receives a PNG of the
//! session at each step.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_rdp::RdpFactory;
use arc_core::backend::{BackendFactory, BackendRegistry, ClipboardOp};
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Error, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
    SessionManager, SessionState,
};

fn sample_colours(frame: &Frame) -> usize {
    (0..frame.width)
        .step_by(37)
        .flat_map(|x| (0..frame.height).step_by(23).map(move |y| (x, y)))
        .filter_map(|(x, y)| frame.pixel(x, y))
        .map(|p| [p[0], p[1], p[2]])
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// Waits until the desktop shows more than a couple of colours (the session is drawn).
async fn wait_for_desktop(session: &SessionHandle) -> Frame {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let frame = session.frame().expect("a frame");
        if sample_colours(&frame) >= 3 {
            return frame;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the session desktop was not drawn in time"
        );
        let _ = session
            .wait_for_change(Duration::from_secs(5), None)
            .await
            .unwrap();
    }
}

async fn type_and_expect_change(session: &SessionHandle, text: &str) {
    let before = session.frame().unwrap();
    session
        .input(
            &[
                Command::Click {
                    x: Some(300),
                    y: Some(300),
                    button: None,
                    count: None,
                },
                Command::Type { text: text.into() },
            ],
            &InputOptions {
                wait_settle_ms: Some(500),
                ..InputOptions::default()
            },
        )
        .await
        .unwrap();
    // The settle wait may already include the change; otherwise wait for a further frame.
    let mut changed = session.frame().unwrap();
    let mut diff = arc_core::image::diff(&before, &changed);
    if diff.changed_ratio <= 0.0001 {
        changed = session
            .wait_for_change(Duration::from_secs(10), Some(0.0001))
            .await
            .unwrap()
            .expect("typing changes the screen");
        diff = arc_core::image::diff(&before, &changed);
    }
    println!(
        "after typing: generation {} {:.2}% of pixels changed, bounds {:?}",
        changed.generation,
        diff.changed_ratio * 100.0,
        diff.bounds
    );
    assert!(
        diff.changed_ratio > 0.0001,
        "typing should change the screen: {diff:?}"
    );
}

/// `requestedProtocols` of the X.224 connection request (MS-RDPBCGR 2.2.1.1).
const PROTOCOL_SSL: u32 = 0x1;
const PROTOCOL_HYBRID: u32 = 0x2;
const PROTOCOL_HYBRID_EX: u32 = 0x4;
/// What a server that requires CredSSP answers a client that did not offer it.
const HYBRID_REQUIRED_BY_SERVER: u32 = 0x125d;

/// Sends the X.224 connection request every RDP client starts with, offering
/// `requested`, and returns the protocol the server selected or the failure
/// code it answered.
async fn negotiate(address: &str, requested: u32) -> Result<u32, u32> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0, 0, 0, 0,
    ];
    request[15..].copy_from_slice(&requested.to_le_bytes());
    let (code, kind) = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("the RDP port accepts");
        stream
            .write_all(&request)
            .await
            .expect("send the X.224 request");
        let mut reply = [0u8; 19];
        stream
            .read_exact(&mut reply)
            .await
            .expect("the X.224 response");
        (
            u32::from_le_bytes([reply[15], reply[16], reply[17], reply[18]]),
            reply[11],
        )
    })
    .await
    .expect("the server answers the X.224 request");
    match kind {
        2 | 3 => Ok(code),
        1 => Err(code),
        other => panic!("unexpected RDP negotiation response type {other}"),
    }
}

/// An NLA server picks CredSSP for a client that offers it and refuses one that
/// offers TLS only, so the session that follows cannot be a TLS-only one.
async fn assert_server_requires_nla(address: &str) {
    let selected = negotiate(address, PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX)
        .await
        .unwrap_or_else(|code| {
            panic!(
                "the server refused TLS | CredSSP | CredSSP early user authorization: {code:#06x}"
            )
        });
    println!("negotiation: the server selected protocol {selected} (2 is CredSSP / NLA)");
    assert!(
        selected == PROTOCOL_HYBRID || selected == PROTOCOL_HYBRID_EX,
        "an NLA server selects CredSSP, not protocol {selected}"
    );
    let refusal = negotiate(address, PROTOCOL_SSL)
        .await
        .expect_err("an NLA server refuses a TLS-only client");
    println!("negotiation: a TLS-only client is refused with {refusal:#06x}");
    assert_eq!(
        refusal, HYBRID_REQUIRED_BY_SERVER,
        "the server must require NLA"
    );
}

/// With `ARC_TEST_RDP_SHOT_DIR` set, saves the frame there as `<name>.png`.
fn save_shot(frame: &Frame, name: &str) {
    let Ok(dir) = std::env::var("ARC_TEST_RDP_SHOT_DIR") else {
        return;
    };
    let png = arc_core::image::encode_png(frame).expect("a PNG");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{name}.png")), png);
}

/// Waits until a light area covers the middle of the screen: the maximized
/// Notepad that the Windows workflow's Startup shortcut opens in the test
/// user's new session. The first logon of a profile is slow on a hosted runner,
/// so this allows far longer than `wait_for_desktop`.
async fn wait_for_light_area(session: &SessionHandle) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
    loop {
        let frame = session.frame().expect("a frame");
        let light = |x: u32, y: u32| {
            frame
                .pixel(x, y)
                .is_some_and(|p| p[..3].iter().all(|c| *c >= 200))
        };
        let xs = [frame.width / 4, frame.width / 2, frame.width * 3 / 4];
        let ys = [
            frame.height / 6,
            frame.height / 3,
            frame.height / 2,
            frame.height * 2 / 3,
        ];
        if xs.iter().all(|x| ys.iter().all(|y| light(*x, *y))) {
            println!(
                "a light area covers the middle of the {}x{} session",
                frame.width, frame.height
            );
            save_shot(&frame, "notepad");
            return;
        }
        let state = session.state();
        if !state.is_connected() || tokio::time::Instant::now() >= deadline {
            save_shot(&frame, "no-notepad");
            panic!(
                "the session never showed Notepad ({state:?}): {} sampled colours, the middle stayed {:?}",
                sample_colours(&frame),
                frame.pixel(frame.width / 2, frame.height / 2)
            );
        }
        let _ = session
            .wait_for_change(Duration::from_secs(5), None)
            .await
            .expect("a frame change");
    }
}

fn hotkey(keys: &[&str]) -> Command {
    Command::Hotkey {
        keys: keys
            .iter()
            .map(|key| key.parse().expect("a key name"))
            .collect(),
    }
}

/// Sends `commands` and returns the first frame that differs from `before` in
/// more than 0.01% of its pixels.
async fn send_and_expect_change(
    session: &SessionHandle,
    before: &Frame,
    commands: &[Command],
) -> Frame {
    session
        .input(
            commands,
            &InputOptions {
                wait_settle_ms: Some(1000),
                ..InputOptions::default()
            },
        )
        .await
        .expect("send input");
    let mut changed = session.frame().expect("a frame");
    if arc_core::image::diff(before, &changed).changed_ratio <= 0.0001 {
        changed = session
            .wait_for_change(Duration::from_secs(10), Some(0.0001))
            .await
            .expect("wait for a frame")
            .expect("the commands change the screen");
    }
    changed
}

/// Sets the client clipboard, pastes it into Notepad, types after it and copies
/// the whole document back. The client clipboard must then read as the pasted
/// and the typed text, which shows that typing and both clipboard directions
/// reached the session.
async fn nla_typing_and_clipboard(session: &SessionHandle) {
    const PASTED: &str = "arc-clipboard-7";
    const TYPED: &str = "-typed-42";
    let before = session.frame().expect("a frame");
    let (x, y) = (
        i32::try_from(before.width / 2).expect("a frame width"),
        i32::try_from(before.height / 2).expect("a frame height"),
    );
    session
        .clipboard(ClipboardOp::Set {
            text: PASTED.into(),
        })
        .await
        .expect("set the clipboard");
    let changed = send_and_expect_change(
        session,
        &before,
        &[
            // Let the window finish opening before the click gives it the focus.
            Command::Wait { ms: 1000 },
            Command::Click {
                x: Some(x),
                y: Some(y),
                button: None,
                count: None,
            },
            Command::Wait { ms: 500 },
            hotkey(&["ctrl", "v"]),
            Command::Type { text: TYPED.into() },
        ],
    )
    .await;
    let diff = arc_core::image::diff(&before, &changed);
    println!(
        "after pasting and typing: {:.2}% of the pixels changed, bounds {:?}",
        diff.changed_ratio * 100.0,
        diff.bounds
    );
    save_shot(&changed, "typed");
    session
        .input(
            &[hotkey(&["ctrl", "a"]), hotkey(&["ctrl", "c"])],
            &InputOptions::default(),
        )
        .await
        .expect("select all and copy");
    let expected = format!("{PASTED}{TYPED}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let text = session
            .clipboard(ClipboardOp::Get)
            .await
            .expect("read the clipboard");
        // Until the server's copy arrives this still reads the text set above.
        if text.as_deref() == Some(expected.as_str()) || tokio::time::Instant::now() >= deadline {
            assert_eq!(
                text,
                Some(expected),
                "the text copied in the session must reach the client clipboard"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// With NLA, CredSSP checks the password before any session exists, so a wrong
/// one must end the attempt as an authentication failure.
async fn nla_wrong_password_is_auth_failed(endpoint: &Endpoint) {
    let mut wrong = endpoint.clone();
    wrong.password = Some(SecretString::new("not-the-password"));
    let backend = RdpFactory.create(&wrong).await.expect("an RDP backend");
    let error = tokio::time::timeout(Duration::from_secs(60), backend.connect())
        .await
        .expect("a wrong password ends the connection attempt")
        .expect_err("a wrong password must not connect");
    println!("wrong password: {error}");
    assert!(
        matches!(error, Error::AuthFailed(_)),
        "a wrong password is an authentication failure, got {error:?}"
    );
}

#[tokio::test]
#[ignore = "needs an RDP server; see the module documentation"]
async fn live_rdp_shows_the_desktop_and_accepts_typing() {
    // `RUST_LOG=ironrdp=debug` shows the connection sequence.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let address = std::env::var("ARC_TEST_RDP").expect("set ARC_TEST_RDP=host:port");
    let password = std::env::var("ARC_TEST_RDP_PASSWORD").expect("set ARC_TEST_RDP_PASSWORD");
    let username = std::env::var("ARC_TEST_RDP_USER").unwrap_or_else(|_| "tester".into());
    let expect = std::env::var("ARC_TEST_RDP_EXPECT").unwrap_or_default();
    let nla = match expect.as_str() {
        "" => false,
        "nla" => true,
        other => panic!("ARC_TEST_RDP_EXPECT is nla or unset, got {other:?}"),
    };
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_RDP must be host:port");
    let mut endpoint = Endpoint::new(Protocol::Rdp, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.username = Some(username);
    endpoint.password = Some(SecretString::new(password));
    let endpoint_template = endpoint.clone();

    if nla {
        assert_server_requires_nla(&address).await;
    }

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(RdpFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let session = tokio::time::timeout(Duration::from_secs(60), sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    let summary = session.summary();
    println!("connected: {}", summary.backend);
    if nla {
        save_shot(&session.frame().expect("a frame"), "connected");
        wait_for_light_area(&session).await;
    }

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
    assert_eq!(
        (shot.width, shot.height),
        (640, desktop.height * 640 / desktop.width)
    );
    println!(
        "desktop: {}x{}, {} sampled colours",
        desktop.width,
        desktop.height,
        sample_colours(&desktop)
    );

    if nla {
        nla_typing_and_clipboard(&session).await;
        sessions.close(&session.id).await.unwrap();
        assert_eq!(session.state(), SessionState::Disconnected);
        assert!(sessions.list().is_empty());
        nla_wrong_password_is_auth_failed(&endpoint_template).await;
        return;
    }

    type_and_expect_change(&session, "echo arc-rdp-live-42\n").await;

    // Named keys go through scan codes: a hotkey clears the terminal screen.
    session
        .input(
            &[Command::Hotkey {
                keys: vec!["ctrl".parse().unwrap(), "l".parse().unwrap()],
            }],
            &InputOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        session
            .wait_for_change(Duration::from_secs(5), Some(0.0001))
            .await
            .unwrap()
            .is_some(),
        "Ctrl+L clears the terminal"
    );

    sessions.close(&session.id).await.unwrap();
    assert_eq!(session.state(), SessionState::Disconnected);
    assert!(sessions.list().is_empty());
}

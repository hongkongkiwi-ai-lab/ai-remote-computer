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
//! xrdp negotiates TLS security only and does not implement NLA (CredSSP); that
//! path, and the logon error a Windows server sends after a wrong password,
//! need a Windows machine. xrdp itself shows an error dialog and keeps the
//! session, which `arc` cannot tell apart without OCR.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_rdp::RdpFactory;
use arc_core::backend::BackendRegistry;
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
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
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_RDP must be host:port");
    let mut endpoint = Endpoint::new(Protocol::Rdp, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.username = Some(username);
    endpoint.password = Some(SecretString::new(password));

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(RdpFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let session = tokio::time::timeout(Duration::from_secs(60), sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    let summary = session.summary();
    println!("connected: {}", summary.backend);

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

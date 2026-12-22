//! Live test against a real VNC server, through the session API an agent uses:
//!
//! ```sh
//! docker build -t arc-test-vnc tests/fixtures/vnc
//! docker run -d --rm -p 5901:5900 arc-test-vnc
//! ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass cargo test -p arc-backend-vnc --test live_vnc -- --ignored --nocapture
//! ```
//!
//! The fixture runs Xvfb with a terminal and a clock. The test checks that the
//! first screenshot shows a real desktop, then types into the terminal and
//! waits for the screen to change.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_vnc::VncFactory;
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

/// Connects through a `SessionManager` and returns the manager and the session.
pub async fn live_session(
    endpoint: Endpoint,
    register: impl FnOnce(&mut BackendRegistry),
) -> (Arc<SessionManager>, Arc<SessionHandle>) {
    let mut registry = BackendRegistry::new();
    register(&mut registry);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));
    let session = tokio::time::timeout(Duration::from_secs(60), sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    assert_eq!(session.state(), SessionState::Connected);
    (sessions, session)
}

/// Clicks into the terminal, types `text` and waits until the screen differs.
pub async fn type_and_expect_change(session: &SessionHandle, text: &str) -> Frame {
    let before = session
        .screenshot(&ScreenshotOptions::default())
        .await
        .unwrap();
    let Capture::Image(before) = before else {
        panic!("expected an image")
    };
    session
        .input(
            &[
                Command::Click {
                    x: Some(120),
                    y: Some(160),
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
    let mut diff = arc_core::image::diff(&before.frame, &changed);
    if diff.changed_ratio <= 0.0001 {
        changed = session
            .wait_for_change(Duration::from_secs(10), Some(0.0001))
            .await
            .unwrap()
            .expect("typing changes the screen");
        diff = arc_core::image::diff(&before.frame, &changed);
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
    changed
}

#[tokio::test]
#[ignore = "needs a VNC server; see the module documentation"]
async fn live_vnc_shows_the_desktop_and_accepts_typing() {
    let address = std::env::var("ARC_TEST_VNC").expect("set ARC_TEST_VNC=host:port");
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_default();
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_VNC must be host:port");
    let mut endpoint = Endpoint::new(Protocol::Vnc, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.password = (!password.is_empty()).then(|| SecretString::new(password));

    let (sessions, session) = live_session(endpoint, |registry| {
        registry.register(Arc::new(VncFactory), &[Protocol::Ard])
    })
    .await;
    let summary = session.summary();
    println!(
        "connected: {} ({}x{})",
        summary.backend,
        summary.frame.as_ref().unwrap().width,
        summary.frame.as_ref().unwrap().height
    );
    // The terminal, the clock and the blue root are drawn shortly after the
    // session connects; every screenshot asks the server for a fresh full frame.
    let mut colours = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while colours < 3 && tokio::time::Instant::now() < deadline {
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
        assert_eq!(shot.map.scale_x, 2.0);
        colours = sample_colours(&shot.frame);
        if colours < 3 {
            let _ = session
                .wait_for_change(Duration::from_secs(2), None)
                .await
                .unwrap();
        }
    }
    assert!(
        colours >= 3,
        "the desktop should show a terminal and a clock on a blue root, found {colours} sampled colours"
    );

    type_and_expect_change(&session, "echo arc-live-42\n").await;

    sessions.close(&session.id).await.unwrap();
    assert_eq!(session.state(), SessionState::Disconnected);
    assert!(sessions.list().is_empty());
}

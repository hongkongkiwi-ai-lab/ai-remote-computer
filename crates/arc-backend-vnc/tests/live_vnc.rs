//! Live test against a real VNC server, through the session API an agent uses:
//!
//! ```sh
//! docker build -t arc-test-vnc tests/fixtures/vnc
//! docker run -d --rm -p 5901:5900 -p 5902:5902 arc-test-vnc
//! ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass cargo test -p arc-backend-vnc --test live_vnc -- --ignored --nocapture
//! ```
//!
//! The fixture runs Xvfb with a terminal and a clock. The test checks that the
//! first screenshot shows a real desktop, then types into the terminal and
//! waits for the screen to change.
//!
//! The fixture's second server speaks TLS through VeNCrypt with a self-signed
//! certificate and the same password. Set `ARC_TEST_VNC_TLS=127.0.0.1:5902` to
//! run the TLS tests against it; without it they skip. The plain server stays in
//! `ARC_TEST_VNC`.
//!
//! The plain server is x11vnc, which speaks Tight; the `tight` test forces it to
//! send Tight, Zlib and ZRLE in turn and prints what a full frame costs in each.
//!
//! A Mac with Screen Sharing on and "VNC viewers may control screen with
//! password" switched off is covered by the `macos` tests; they need the macOS
//! account's user name and password, pick the login with `ARC_TEST_ARD_SECURITY`
//! (`ard`, `rsa` or `srp`, as the `security` option spells them) and send no input.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use arc_backend_vnc::{SecurityPreference, VncBackend, VncFactory};
use arc_core::backend::{BackendRegistry, SessionBackend};
use arc_core::error::Error;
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
    live_session_tolerant(
        endpoint,
        register,
        arc_core::session::DEFAULT_CONNECT_TIMEOUT,
        Duration::from_secs(60),
    )
    .await
}

/// [`live_session`] with a longer wait for the first frame, for a server that
/// first has to set up a login session (macOS Screen Sharing does).
pub async fn live_session_tolerant(
    endpoint: Endpoint,
    register: impl FnOnce(&mut BackendRegistry),
    first_frame: Duration,
    overall: Duration,
) -> (Arc<SessionManager>, Arc<SessionHandle>) {
    let mut registry = BackendRegistry::new();
    register(&mut registry);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)).with_limits(
        8,
        first_frame,
        arc_core::session::DEFAULT_MAX_RECONNECTS,
    ));
    let session = tokio::time::timeout(overall, sessions.connect(endpoint))
        .await
        .expect("connects in time")
        .expect("connect");
    assert_eq!(session.state(), SessionState::Connected);
    (sessions, session)
}

fn register(registry: &mut BackendRegistry) {
    registry.register(Arc::new(VncFactory), &[Protocol::Ard]);
}

fn tls_endpoint(address: &str, password: &str, options: &[(&str, &str)]) -> Endpoint {
    let (host, port) = address.rsplit_once(':').expect("host:port");
    let mut endpoint = Endpoint::new(Protocol::Vnc, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.password = (!password.is_empty()).then(|| SecretString::new(password));
    for (key, value) in options {
        endpoint
            .options
            .insert((*key).to_string(), (*value).to_string());
    }
    endpoint
}

async fn connect_error(endpoint: &Endpoint) -> Error {
    VncBackend::new(endpoint)
        .unwrap()
        .connect()
        .await
        .expect_err("the connection fails")
}

/// Screenshots until the desktop is drawn and returns how many colours a sample finds.
async fn desktop_colours(session: &SessionHandle) -> usize {
    desktop_colours_within(session, Duration::from_secs(30)).await
}

/// [`desktop_colours`] with its own patience; the last screenshot is kept in
/// `ARC_TEST_SHOT_DIR` when that is set.
async fn desktop_colours_within(session: &SessionHandle, wait: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + wait;
    let shot_dir = std::env::var_os("ARC_TEST_SHOT_DIR");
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
            if let Some(dir) = &shot_dir {
                let _ = std::fs::create_dir_all(dir);
                let extension = shot.mime.rsplit('/').next().unwrap_or("bin");
                let _ = std::fs::write(
                    std::path::Path::new(dir).join(format!("last.{extension}")),
                    &shot.data,
                );
            }
            return colours;
        }
        let _ = session
            .wait_for_change(Duration::from_secs(2), None)
            .await
            .unwrap();
    }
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

#[tokio::test]
#[ignore = "needs the fixture's TLS server; see the module documentation"]
async fn live_vnc_tls_vencrypt_shows_the_desktop_and_checks_the_certificate() {
    let Ok(address) = std::env::var("ARC_TEST_VNC_TLS") else {
        println!("skipped: set ARC_TEST_VNC_TLS=host:port");
        return;
    };
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_default();

    // tls=auto takes VeNCrypt X509VNC over the anonymous types and, by default,
    // accepts the self-signed certificate while saying which one it was.
    let (sessions, session) = live_session(tls_endpoint(&address, &password, &[]), register).await;
    let backend = session.summary().backend;
    println!("connected: {backend}");
    let certificate =
        "VNC Authentication over VeNCrypt X509VNC, TLS certificate CN=arc-test-vnc-tls, sha256:";
    assert!(backend.contains(certificate), "{backend}");
    let colours = desktop_colours(&session).await;
    assert!(
        colours >= 3,
        "the desktop should show a terminal and a clock on a blue root, found {colours} sampled colours"
    );
    sessions.close(&session.id).await.unwrap();
    let pin = backend
        .rsplit("sha256:")
        .next()
        .unwrap()
        .trim_end_matches(')')
        .to_string();
    assert_eq!(pin.len(), 64, "{pin}");

    // The pin accepts this certificate, and nothing else.
    let (pinned_sessions, session) = live_session(
        tls_endpoint(
            &address,
            &password,
            &[("tls-pin", &format!("sha256:{pin}"))],
        ),
        register,
    )
    .await;
    assert!(session.summary().backend.contains(certificate));
    pinned_sessions.close(&session.id).await.unwrap();
    let mut other = pin.clone();
    other.replace_range(0..1, if pin.starts_with('0') { "1" } else { "0" });
    let error = connect_error(&tls_endpoint(
        &address,
        &password,
        &[("tls-pin", &format!("sha256:{other}"))],
    ))
    .await;
    println!("wrong pin: {error}");
    assert!(matches!(error, Error::AuthFailed(_)), "{error}");
    assert!(
        error.to_string().contains(&format!(
            "does not match tls-pin: the server presented certificate CN=arc-test-vnc-tls, sha256:{pin}"
        )),
        "{error}"
    );

    // A certificate no system root signed is refused under strict verification.
    let error = connect_error(&tls_endpoint(
        &address,
        &password,
        &[("tls-verify", "strict")],
    ))
    .await;
    println!("strict: {error}");
    assert!(matches!(error, Error::AuthFailed(_)), "{error}");
    assert!(error.to_string().contains("is not trusted"), "{error}");

    // The password is still checked inside TLS.
    let error = connect_error(&tls_endpoint(&address, "not-the-password", &[])).await;
    println!("wrong password: {error}");
    assert!(matches!(error, Error::AuthFailed(_)), "{error}");
    assert!(!error.to_string().contains("certificate"), "{error}");
}

#[tokio::test]
#[ignore = "needs a plain VNC server; see the module documentation"]
async fn live_vnc_tls_required_refuses_a_plain_server() {
    let address = std::env::var("ARC_TEST_VNC").expect("set ARC_TEST_VNC=host:port");
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_default();
    let error = connect_error(&tls_endpoint(&address, &password, &[("tls", "required")])).await;
    println!("tls=required against a plain server: {error}");
    assert!(matches!(error, Error::InvalidArgument(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("tls=required but the server offers no TLS security type (types: 2)"),
        "{error}"
    );
    // `auto` keeps connecting to it in the clear.
    let (sessions, session) = live_session(
        tls_endpoint(&address, &password, &[("tls", "auto")]),
        register,
    )
    .await;
    assert!(
        session
            .summary()
            .backend
            .contains("VNC Authentication, no session encryption)"),
        "{}",
        session.summary().backend
    );
    sessions.close(&session.id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs the fixture's TLS server; see the module documentation"]
async fn live_vnc_tls_off_is_refused_by_the_tls_only_server() {
    // x11vnc -ssl offers VeNCrypt and anonymous TLS only, so with TLS off there is
    // nothing this client can speak: the connection fails instead of downgrading.
    let Ok(address) = std::env::var("ARC_TEST_VNC_TLS") else {
        println!("skipped: set ARC_TEST_VNC_TLS=host:port");
        return;
    };
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_default();
    let error = connect_error(&tls_endpoint(&address, &password, &[("tls", "off")])).await;
    println!("tls=off: {error}");
    assert!(matches!(error, Error::AuthFailed(_)), "{error}");
    assert!(error.to_string().contains("server offers"), "{error}");
}

/// Tight against the plain fixture, then Zlib and ZRLE on the same screen for comparison.
/// The `encodings` option leaves the server one encoding at a time, so the traffic counter
/// shows what that encoding costs, and every full frame is asked for with `refresh()`.
///
/// ```sh
/// ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass cargo test -p arc-backend-vnc \
///   --test live_vnc tight -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "needs a VNC server that speaks Tight; see the test documentation"]
async fn live_vnc_tight_is_what_the_server_sends_and_what_a_frame_costs() {
    const FRAMES: u64 = 20;
    let address = std::env::var("ARC_TEST_VNC").expect("set ARC_TEST_VNC=host:port");
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_default();
    let mut cost = Vec::new();
    for (name, encoding) in [("tight", 7), ("zlib", 6), ("zrle", 16)] {
        let backend =
            VncBackend::new(&tls_endpoint(&address, &password, &[("encodings", name)])).unwrap();
        backend.connect().await.expect("connect");
        // Only this encoding was advertised, so the first frame came in it.
        assert_eq!(
            backend.traffic()[0].0,
            encoding,
            "the first frame came in something other than {name}"
        );
        // The terminal, the clock and the blue root are drawn shortly after the session
        // connects; a frame or two later the screen has settled.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut colours = 0;
        while colours < 3 && tokio::time::Instant::now() < deadline {
            let frame = backend
                .refresh(Duration::from_secs(15))
                .await
                .expect("refresh");
            colours = sample_colours(&frame);
            if colours < 3 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        assert!(
            colours >= 3,
            "{name}: the desktop should show a terminal and a clock on a blue root, found {colours} sampled colours"
        );
        backend
            .refresh(Duration::from_secs(15))
            .await
            .expect("refresh");
        let before = backend.traffic()[0];
        for _ in 0..FRAMES {
            backend
                .refresh(Duration::from_secs(15))
                .await
                .expect("refresh");
        }
        let after = backend.traffic()[0];
        let rectangles = after.1 - before.1;
        let bytes = after.2 - before.2;
        assert_eq!(after.0, encoding, "only {name} was advertised");
        println!(
            "{name}: {} bytes per full frame over {FRAMES} frames, {rectangles} rectangles in all, {} bytes per rectangle",
            bytes / FRAMES,
            bytes / rectangles.max(1)
        );
        cost.push((name, bytes));
        backend.disconnect().await;
    }
    let per_frame =
        |name: &str| cost.iter().find(|c| c.0 == name).unwrap().1 as f64 / FRAMES as f64;
    println!(
        "Tight is {:.2} times ZRLE and {:.2} times Zlib in bytes per full frame",
        per_frame("tight") / per_frame("zrle"),
        per_frame("tight") / per_frame("zlib")
    );
}

/// macOS Screen Sharing with "VNC viewers may control screen with password"
/// switched off offers only Apple's own security types. `ARC_TEST_ARD_SECURITY` picks the
/// login the way the `security` option does: `ard` is Apple's Diffie-Hellman scheme (30),
/// `rsa` the RSA envelope (33) that Screen Sharing.app itself uses, `srp` SRP alone (36).
/// Without the variable `security=auto` decides, which is the RSA envelope on a Mac that
/// offers it. The RSA and SRP logins leave a key, so the session then runs in Apple's
/// encrypted record layer; the session description says whether it does, and the test
/// checks that against the login:
///
/// ```sh
/// ARC_TEST_ARD=127.0.0.1:5900 ARC_TEST_ARD_USER=<macOS account> ARC_TEST_ARD_PASSWORD=<password> \
///   ARC_TEST_ARD_SECURITY=rsa cargo test -p arc-backend-vnc --test live_vnc macos -- --ignored --nocapture
/// ```
///
/// The endpoint is somebody's real desktop, so these tests send no input.
/// `None` when the variables are not set; the tests then skip.
async fn macos_session() -> Option<(Arc<SessionManager>, Arc<SessionHandle>)> {
    let address = std::env::var("ARC_TEST_ARD").unwrap_or_else(|_| "127.0.0.1:5900".into());
    let (Ok(user), Ok(password)) = (
        std::env::var("ARC_TEST_ARD_USER"),
        std::env::var("ARC_TEST_ARD_PASSWORD"),
    ) else {
        return None;
    };
    let security =
        SecurityPreference::parse(&std::env::var("ARC_TEST_ARD_SECURITY").unwrap_or_default())
            .expect("ARC_TEST_ARD_SECURITY is auto, ard, rsa or srp");
    let (host, port) = address
        .rsplit_once(':')
        .expect("ARC_TEST_ARD must be host:port");
    let mut endpoint = Endpoint::new(Protocol::Ard, host);
    endpoint.port = Some(port.parse().expect("numeric port"));
    endpoint.username = Some(user);
    endpoint.password = Some(SecretString::new(password));
    if let Some(name) = match security {
        SecurityPreference::Ard => Some("ard"),
        SecurityPreference::Rsa => Some("rsa"),
        SecurityPreference::Srp => Some("srp"),
        _ => None,
    } {
        endpoint.options.insert("security".into(), name.into());
    }

    // A first logon on the Mac builds a whole session before anything is drawn.
    let (sessions, session) = live_session_tolerant(
        endpoint,
        register,
        Duration::from_secs(150),
        Duration::from_secs(180),
    )
    .await;
    let summary = session.summary();
    println!(
        "connected: {} ({}x{})",
        summary.backend,
        summary.frame.as_ref().unwrap().width,
        summary.frame.as_ref().unwrap().height
    );
    // The handshake must be the login that was asked for, not the VNC password's, and the
    // session encrypted where the login leaves a key and in the clear where it does not.
    const ENCRYPTED: &str = "session encryption: Apple record layer (AES-128-CBC)";
    let expected = match security {
        SecurityPreference::Ard => {
            "Apple Remote Desktop authentication, no session encryption (Diffie-Hellman login)"
        }
        SecurityPreference::Rsa => "Apple RSA authentication",
        SecurityPreference::Srp => "Apple SRP authentication",
        _ => "Apple ",
    };
    assert!(
        summary.backend.contains(expected),
        "expected {expected:?} in {}",
        summary.backend
    );
    if security == SecurityPreference::Ard {
        assert!(
            !summary.backend.contains("record layer"),
            "the Diffie-Hellman login leaves no key: {}",
            summary.backend
        );
    } else {
        assert!(
            summary.backend.contains(ENCRYPTED),
            "expected {ENCRYPTED:?} in {}",
            summary.backend
        );
    }
    Some((sessions, session))
}

/// The logon and the first frame. This is as far as a Mac gets that has no
/// session to show the account (a hosted macOS gives a new user none).
#[tokio::test]
#[ignore = "needs ARC_TEST_ARD_USER and ARC_TEST_ARD_PASSWORD; see the test documentation"]
async fn live_macos_screen_sharing_logon_and_first_frame() {
    let Some((sessions, session)) = macos_session().await else {
        println!("skipped: set ARC_TEST_ARD_USER and ARC_TEST_ARD_PASSWORD");
        return;
    };
    sessions.close(&session.id).await.unwrap();
}

/// A drawn desktop. Needs a Mac where the account gets a session.
#[tokio::test]
#[ignore = "needs ARC_TEST_ARD_USER and ARC_TEST_ARD_PASSWORD; see the test documentation"]
async fn live_macos_screen_sharing_shows_the_desktop() {
    let Some((sessions, session)) = macos_session().await else {
        println!("skipped: set ARC_TEST_ARD_USER and ARC_TEST_ARD_PASSWORD");
        return;
    };
    let colours = desktop_colours_within(&session, Duration::from_secs(120)).await;
    assert!(
        colours >= 3,
        "a desktop should be drawn, found {colours} sampled colours"
    );

    sessions.close(&session.id).await.unwrap();
}

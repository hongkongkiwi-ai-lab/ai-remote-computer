//! Live end-to-end tests against a real Chromium / Chrome browser speaking CDP.
//!
//! ```sh
//! "/Applications/Chromium.app/Contents/MacOS/Chromium" --headless=new --disable-gpu --remote-debugging-port=9222 --user-data-dir=/tmp/arc-cdp &
//! ARC_TEST_CDP=http://127.0.0.1:9222 cargo test -p arc-backend-cdp --test live_cdp -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use arc_backend_cdp::{CdpClient, CdpFactory, list_targets, resolve_ws_url};
use arc_core::backend::BackendRegistry;
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Frame, Protocol, ScreenshotOptions, SessionManager, SessionState,
};

fn sample_colours(frame: &Frame) -> usize {
    (0..frame.width)
        .step_by(37)
        .flat_map(|x| (0..frame.height).step_by(23).map(move |y| (x, y)))
        .filter_map(|(x, y)| frame.pixel(x, y))
        .map(|p| [p[0], p[1], p[2]])
        .collect::<HashSet<_>>()
        .len()
}

fn cdp_url() -> Option<String> {
    std::env::var("ARC_TEST_CDP")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

const TEST_PAGE_HTML: &str = "<!doctype html><html><head><meta charset='utf-8'><style>body{font-family:sans-serif;background:#102030;color:#fff;margin:24px}button{background:#2ea043;color:#fff;border:0;padding:14px 22px;font-size:16px}input{padding:10px;font-size:16px;margin-right:12px}</style></head><body><h1>ARC CDP Live</h1><input id='name' type='text' aria-label='Name' placeholder='Name'><button id='btn' onclick=\"document.getElementById('out').textContent='clicked:'+document.getElementById('name').value\">Submit</button><div id='out'>idle</div></body></html>";

fn test_page_url() -> String {
    let encoded = TEST_PAGE_HTML
        .replace('%', "%25")
        .replace('#', "%23")
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace('"', "%22")
        .replace(' ', "%20");
    format!("data:text/html;charset=utf-8,{encoded}")
}

async fn wait_for_selector(client: &CdpClient, selector: &str) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let matched = client.query_selector_all(selector).await.expect("query");
        if matched.as_array().is_some_and(|arr| !arr.is_empty()) {
            return matched;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "selector {selector} never appeared"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "requires a live Chromium instance in ARC_TEST_CDP"]
async fn cdp_client_end_to_end() {
    let Some(base_url) = cdp_url() else {
        eprintln!("ARC_TEST_CDP not set, skipping");
        return;
    };

    let targets = list_targets(&base_url).expect("list_targets");
    assert!(
        targets.iter().any(|t| t.kind == "page"),
        "expected at least one page target, got {targets:?}"
    );
    let ws_url = resolve_ws_url(&base_url, None).expect("resolve_ws_url");
    assert!(ws_url.starts_with("ws://") || ws_url.starts_with("wss://"));

    let client = CdpClient::connect(&ws_url)
        .await
        .expect("CdpClient::connect");
    client.navigate(&test_page_url()).await.expect("navigate");

    let buttons = wait_for_selector(&client, "#btn").await;
    let inputs = wait_for_selector(&client, "#name").await;

    let heading = client
        .evaluate("document.querySelector('h1').textContent", false)
        .await
        .expect("evaluate heading");
    assert_eq!(heading["result"]["value"], "ARC CDP Live");

    let ax = client
        .accessibility_snapshot()
        .await
        .expect("accessibility_snapshot");
    assert!(!ax.is_empty(), "expected non-empty accessibility tree");
    assert!(
        ax.iter()
            .any(|n| n.role == "button" && n.name.contains("Submit")),
        "expected Submit button in AX tree, got {ax:?}"
    );

    let in_box = &inputs[0];
    let ix = in_box["x"].as_f64().unwrap() + in_box["width"].as_f64().unwrap() / 2.0;
    let iy = in_box["y"].as_f64().unwrap() + in_box["height"].as_f64().unwrap() / 2.0;
    client.click(ix, iy, "left", 1).await.expect("click input");
    client
        .insert_text("arc-live-test")
        .await
        .expect("insert_text");

    let btn_box = &buttons[0];
    let bx = btn_box["x"].as_f64().unwrap() + btn_box["width"].as_f64().unwrap() / 2.0;
    let by = btn_box["y"].as_f64().unwrap() + btn_box["height"].as_f64().unwrap() / 2.0;
    client.click(bx, by, "left", 1).await.expect("click button");

    let out = client
        .evaluate("document.getElementById('out').textContent", false)
        .await
        .expect("evaluate out");
    assert_eq!(out["result"]["value"], "clicked:arc-live-test");

    let png = client.screenshot_png().await.expect("screenshot_png");
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"), "valid PNG signature");
    let img = image::load_from_memory(&png).expect("decode PNG");
    assert!(img.width() > 0 && img.height() > 0);
}

#[tokio::test]
#[ignore = "requires a live Chromium instance in ARC_TEST_CDP"]
async fn cdp_backend_session_manager() {
    let Some(base_url) = cdp_url() else {
        eprintln!("ARC_TEST_CDP not set, skipping");
        return;
    };

    // Ensure the active page has rendered content before connecting CdpBackend.
    let ws_url = resolve_ws_url(&base_url, None).expect("resolve_ws_url");
    let setup_client = CdpClient::connect(&ws_url).await.expect("setup connect");
    setup_client
        .navigate(&test_page_url())
        .await
        .expect("setup navigate");
    wait_for_selector(&setup_client, "#btn").await;
    drop(setup_client);

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(CdpFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let endpoint = Endpoint::new(Protocol::Cdp, base_url);
    let session = sessions.connect(endpoint).await.expect("connect");
    assert_eq!(session.state(), SessionState::Connected);

    let displays = session.displays().await.expect("displays");
    assert_eq!(displays.len(), 1);
    assert!(displays[0].primary);
    assert!(displays[0].width > 0 && displays[0].height > 0);

    let shot = session
        .screenshot(&ScreenshotOptions::default())
        .await
        .expect("screenshot");
    let frame = match shot {
        Capture::Image(img) => img.frame,
        Capture::Unchanged { .. } => panic!("expected image frame on first capture"),
    };
    let colours = sample_colours(&frame);
    assert!(
        colours > 1,
        "expected a multi-colour Chromium screenshot, got {colours} colours"
    );

    session
        .input(
            &[Command::Click {
                x: Some(10),
                y: Some(10),
                button: None,
                count: Some(1),
            }],
            &InputOptions::default(),
        )
        .await
        .expect("input click");

    let _ = sessions.close(&session.id).await;
}

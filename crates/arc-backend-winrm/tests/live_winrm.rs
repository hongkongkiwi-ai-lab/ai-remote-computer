//! Live end-to-end tests against a real Windows WinRM server (`HTTP`/`HTTPS` WS-Man SOAP).
//!
//! ```sh
//! ARC_TEST_WINRM=127.0.0.1:5985 ARC_TEST_WINRM_USER=arc-winrm ARC_TEST_WINRM_PASSWORD=... \
//!   cargo test -p arc-backend-winrm --test live_winrm -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_backend_winrm::{WinrmClient, WinrmConfig, WinrmFactory};
use arc_core::backend::{BackendFileOp, BackendRegistry};
use arc_core::{Endpoint, Protocol, SecretString, SessionManager, SessionState};

fn winrm_env() -> Option<(String, u16, bool, String, String)> {
    let addr = std::env::var("ARC_TEST_WINRM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let user = std::env::var("ARC_TEST_WINRM_USER").expect("ARC_TEST_WINRM_USER");
    let pass = std::env::var("ARC_TEST_WINRM_PASSWORD").expect("ARC_TEST_WINRM_PASSWORD");
    let (host, port_s) = addr.rsplit_once(':').unwrap_or((&addr, "5985"));
    let port: u16 = port_s.parse().expect("numeric WinRM port");
    let use_tls = std::env::var("ARC_TEST_WINRM_TLS")
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(port == 5986);
    Some((host.to_string(), port, use_tls, user, pass))
}

#[test]
#[ignore = "requires ARC_TEST_WINRM, ARC_TEST_WINRM_USER, ARC_TEST_WINRM_PASSWORD"]
fn winrm_command_and_limits() {
    let Some((host, port, use_tls, user, pass)) = winrm_env() else {
        eprintln!("ARC_TEST_WINRM not set, skipping");
        return;
    };

    let client = WinrmClient::new(WinrmConfig::from_host(
        &host,
        Some(port),
        use_tls,
        user,
        pass,
    ));
    let out = client
        .run_command("cmd /c echo arc-winrm-ok")
        .expect("run_command");
    assert_eq!(out.exit_code, 0);
    assert!(
        out.stdout.contains("arc-winrm-ok"),
        "unexpected stdout: {:?}",
        out.stdout
    );

    let limited = client
        .run_command_with_limits(
            "cmd /c echo 012345678901234567890123456789",
            Duration::from_secs(15),
            12,
        )
        .expect("run_command_with_limits");
    assert_eq!(limited.exit_code, 0);
    assert!(limited.truncated);
    assert!(limited.stdout.len() <= 12);
}

#[test]
#[ignore = "requires ARC_TEST_WINRM, ARC_TEST_WINRM_USER, ARC_TEST_WINRM_PASSWORD"]
fn winrm_file_transfer_and_manage() {
    let Some((host, port, use_tls, user, pass)) = winrm_env() else {
        eprintln!("ARC_TEST_WINRM not set, skipping");
        return;
    };

    let client = WinrmClient::new(WinrmConfig::from_host(
        &host,
        Some(port),
        use_tls,
        user,
        pass,
    ));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let dir = format!("C:\\Windows\\Temp\\arc-winrm-live-{stamp}");
    let bin_path = format!("{dir}\\payload.bin");
    let txt_path = format!("{dir}\\note.txt");
    let renamed_path = format!("{dir}\\note-renamed.txt");

    client
        .file_manage(&dir, BackendFileOp::Mkdir)
        .expect("mkdir");

    // Larger than one 1536-byte upload chunk to verify multi-chunk reassembly.
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let written = client
        .upload_bytes(&bin_path, &payload)
        .expect("upload_bytes");
    assert_eq!(written, payload.len() as u64);

    let downloaded = client
        .download_bytes(&bin_path, 16 * 1024)
        .expect("download_bytes");
    assert_eq!(downloaded, payload);

    client
        .file_manage(
            &txt_path,
            BackendFileOp::Write {
                text: "hello-winrm-live".into(),
            },
        )
        .expect("write");

    let stat = client
        .file_manage(&txt_path, BackendFileOp::Stat)
        .expect("stat");
    assert_eq!(stat.kind.as_deref(), Some("file"));
    assert_eq!(stat.size, Some(16));

    let listing = client.file_manage(&dir, BackendFileOp::List).expect("list");
    let entries = listing.entries.unwrap_or_default();
    assert!(entries.iter().any(|e| e.contains("payload.bin")));
    assert!(entries.iter().any(|e| e.contains("note.txt")));

    let read = client
        .file_manage(&txt_path, BackendFileOp::Read { max_bytes: 1024 })
        .expect("read");
    assert_eq!(read.text.as_deref(), Some("hello-winrm-live"));

    client
        .file_manage(
            &txt_path,
            BackendFileOp::Rename {
                to: renamed_path.clone(),
            },
        )
        .expect("rename");

    let stat_renamed = client
        .file_manage(&renamed_path, BackendFileOp::Stat)
        .expect("stat renamed");
    assert_eq!(stat_renamed.kind.as_deref(), Some("file"));

    client
        .file_manage(&dir, BackendFileOp::Remove)
        .expect("remove temp dir");
}

#[tokio::test]
#[ignore = "requires ARC_TEST_WINRM, ARC_TEST_WINRM_USER, ARC_TEST_WINRM_PASSWORD"]
async fn winrm_backend_connect_and_terminal() {
    let Some((host, port, use_tls, user, pass)) = winrm_env() else {
        eprintln!("ARC_TEST_WINRM not set, skipping");
        return;
    };

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(WinrmFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Winrm, host);
    endpoint.port = Some(port);
    endpoint.username = Some(user);
    endpoint.password = Some(SecretString::new(pass));
    endpoint
        .options
        .insert("tls".into(), if use_tls { "true" } else { "false" }.into());

    let session = sessions.connect(endpoint).await.expect("connect winrm");
    assert_eq!(session.state(), SessionState::Connected);

    let out = session
        .backend()
        .terminal("whoami", Duration::from_secs(15), 4096)
        .await
        .expect("terminal whoami");
    assert_eq!(out.exit_code, 0);
    assert!(!out.stdout.trim().is_empty(), "expected non-empty whoami");

    let _ = sessions.close(&session.id).await;
}

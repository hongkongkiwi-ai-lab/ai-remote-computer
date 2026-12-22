//! Live test against a real sshd, through the API an agent uses.
//!
//! ```sh
//! eval "$(crates/arc-ssh/scripts/live-sshd.sh up)"   # throwaway sshd as the current user
//! cargo test -p arc-ssh -- --include-ignored
//! crates/arc-ssh/scripts/live-sshd.sh down
//! ```
//!
//! `ARC_TEST_SSH_DEST` is a destination that works non-interactively and
//! `ARC_TEST_SSH_OPTIONS` holds space-separated `-o Key=Value` pairs. The
//! tunnel check runs only when `ARC_TEST_SSH_TUNNEL` is set: `self` means the
//! destination is this machine and the test starts its own TCP echo server;
//! `host:port` must name a TCP echo server reachable from the remote side.
//! When `ARC_TEST_SSH_BAD_OPTIONS` is set, its options must fail to
//! authenticate; the negative checks at the end use them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use arc_core::Error;
use arc_ssh::{Direction, SshSession, SshTarget};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, split},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(30);
const OUTPUT: usize = 64 * 1024;

fn target(destination: &str, options: &str) -> SshTarget {
    let mut target = SshTarget::new(destination);
    for option in options.split_whitespace() {
        target = target.with_option(option);
    }
    target
}

#[tokio::test]
#[ignore = "needs ARC_TEST_SSH_DEST"]
async fn live_ssh() {
    let destination = std::env::var("ARC_TEST_SSH_DEST")
        .expect("set ARC_TEST_SSH_DEST; see crates/arc-ssh/scripts/live-sshd.sh");
    let options = std::env::var("ARC_TEST_SSH_OPTIONS").unwrap_or_default();
    let files = tempfile::tempdir().unwrap();
    let session = SshSession::new(target(&destination, &options), files.path());

    session.check().await.unwrap();

    let output = session
        .run("printf hello-arc", LIMIT, OUTPUT)
        .await
        .unwrap();
    assert_eq!(output.command, "printf hello-arc");
    assert_eq!(output.exit_code, Some(0));
    assert_eq!(output.stdout, "hello-arc");
    assert_eq!(output.stderr, "");
    assert!(!output.timed_out && !output.truncated);

    let output = session
        .run(
            "printf stdout-text; printf stderr-text >&2; exit 3",
            LIMIT,
            OUTPUT,
        )
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(3));
    assert_eq!(output.stdout, "stdout-text");
    assert_eq!(output.stderr, "stderr-text");

    let started = std::time::Instant::now();
    let output = session
        .run("sleep 30", Duration::from_secs(1), OUTPUT)
        .await
        .unwrap();
    assert!(output.timed_out);
    assert_eq!(output.exit_code, None);
    assert_eq!(output.stdout, "");
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", output);

    let output = session
        .run("printf %2048s a; printf %2048s b >&2", LIMIT, 16)
        .await
        .unwrap();
    assert_eq!(output.exit_code, Some(0));
    assert!(output.truncated);
    assert_eq!(output.stdout.len(), 16);
    assert_eq!(output.stderr.len(), 16);

    // Upload, then download the same file through a nested local directory.
    let payload: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(files.path().join("upload.bin"), &payload).unwrap();
    let remote_dir = format!("arc-ssh-live-{}", std::process::id());
    session
        .run(
            &format!("rm -rf {remote_dir} && mkdir -p {remote_dir}"),
            LIMIT,
            OUTPUT,
        )
        .await
        .unwrap();
    let remote = format!("{remote_dir}/copy.bin");
    let upload = session.upload("upload.bin", &remote).await.unwrap();
    assert_eq!(upload.direction, Direction::Upload);
    assert_eq!(upload.remote, remote);
    assert_eq!(upload.bytes, payload.len() as u64);
    let download = session
        .download(&remote, "sub/dir/download.bin")
        .await
        .unwrap();
    assert_eq!(download.direction, Direction::Download);
    assert_eq!(download.remote, remote);
    assert_eq!(download.bytes, payload.len() as u64);
    let root = std::fs::canonicalize(files.path()).unwrap();
    assert_eq!(download.local, root.join("sub/dir/download.bin"));
    assert_eq!(std::fs::read(&download.local).unwrap(), payload);
    assert_eq!(upload.local, root.join("upload.bin"));
    session
        .run(&format!("rm -rf {remote_dir}"), LIMIT, OUTPUT)
        .await
        .unwrap();

    for name in ["../x", "", "/etc/passwd", "a/../../b"] {
        assert!(
            matches!(
                session.upload(name, "x").await,
                Err(Error::InvalidArgument(_))
            ),
            "{name:?}"
        );
        assert!(
            matches!(
                session.download("x", name).await,
                Err(Error::InvalidArgument(_))
            ),
            "{name:?}"
        );
    }
    assert!(matches!(
        session.upload("upload.bin", "/tmp/a b").await,
        Err(Error::InvalidArgument(_))
    ));
    assert!(!root.join("x").exists());

    // A missing remote file is a transfer failure, not an authentication one.
    match session
        .download("arc-ssh-live-missing/file", "missing.bin")
        .await
    {
        Err(Error::Backend(message)) => assert!(message.contains("No such file"), "{message}"),
        other => panic!("unexpected result {other:?}"),
    }

    match std::env::var("ARC_TEST_SSH_TUNNEL") {
        Ok(spec) => {
            let (host, port) = if spec == "self" {
                ("127.0.0.1", echo_server().await)
            } else {
                let (host, port) = spec
                    .rsplit_once(':')
                    .expect("ARC_TEST_SSH_TUNNEL must be host:port");
                (
                    host,
                    port.parse()
                        .expect("ARC_TEST_SSH_TUNNEL port must be a number"),
                )
            };
            let tunnel = session.open_tunnel(host, port).await.unwrap();
            let mut stream = timeout(
                LIMIT,
                TcpStream::connect(("127.0.0.1", tunnel.local_port())),
            )
            .await
            .unwrap()
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut echoed = [0u8; 4];
            timeout(LIMIT, stream.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&echoed, b"ping");
            drop(stream);
            let port = tunnel.local_port();
            tunnel.close().await;
            assert!(
                TcpStream::connect(("127.0.0.1", port)).await.is_err(),
                "the forwarded port still accepts after close()"
            );
        }
        Err(_) => eprintln!("ARC_TEST_SSH_TUNNEL is not set; skipping the tunnel check"),
    }

    // A key sshd does not know is an authentication failure everywhere, and
    // the tunnel reports it instead of waiting for its deadline.
    if let Ok(options) = std::env::var("ARC_TEST_SSH_BAD_OPTIONS") {
        let denied = SshSession::new(target(&destination, &options), files.path());
        assert!(
            matches!(denied.check().await, Err(Error::AuthFailed(_))),
            "an unknown key should not authenticate"
        );
        let started = std::time::Instant::now();
        match denied.open_tunnel("127.0.0.1", 80).await {
            Err(Error::AuthFailed(message)) => {
                assert!(
                    message.starts_with("ssh tunnel to 127.0.0.1:80"),
                    "{message}"
                )
            }
            other => panic!("unexpected result {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the tunnel waited instead of reporting the exit"
        );
    }
}

/// A TCP echo server on the loopback interface; returns its port.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = split(socket);
                let _ = copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

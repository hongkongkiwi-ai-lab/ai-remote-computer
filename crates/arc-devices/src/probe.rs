//! The `arc probe` report as lines, for callers that own the screen.
//!
//! `arc_cli::commands::probe` prints what it learns with `println!`, which
//! would land in the middle of the terminal UI, so this is the same handshake
//! written to return its report. Keep the two in step.

use std::net::SocketAddr;
use std::time::Duration;

use arc_core::Protocol;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TIMEOUT: Duration = Duration::from_secs(5);

/// What a VNC, Screen Sharing or RDP server offers before any credentials
/// change hands: the lines `arc probe` prints for `host:port`.
pub async fn probe(host: &str, port: u16, protocol: Protocol) -> Result<Vec<String>, String> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| format!("cannot resolve {host:?}: {error}"))?
        .collect();
    // A name with several addresses is tried in turn, as a session would.
    let mut failure = Err(format!("cannot resolve {host:?}"));
    for address in addresses {
        failure = match connect(address).await {
            Ok(stream) => {
                return if protocol == Protocol::Rdp {
                    rdp(address, stream).await
                } else {
                    rfb(address, stream).await
                };
            }
            Err(error) => Err(error),
        };
    }
    failure
}

async fn connect(address: SocketAddr) -> Result<TcpStream, String> {
    match tokio::time::timeout(TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(format!("{address}: cannot connect: {error}")),
        Err(_) => Err(format!("{address}: connection timed out")),
    }
}

async fn rfb(address: SocketAddr, mut stream: TcpStream) -> Result<Vec<String>, String> {
    let mut hello = [0u8; 12];
    let greeting = match tokio::time::timeout(TIMEOUT, stream.read_exact(&mut hello)).await {
        Ok(Ok(_)) => String::from_utf8_lossy(&hello).trim_end().to_string(),
        Ok(Err(error)) => return Err(format!("{address}: not an RFB server ({error})")),
        Err(_) => return Err(format!("{address}: timed out waiting for the RFB greeting")),
    };
    stream
        .write_all(b"RFB 003.008\n")
        .await
        .map_err(|error| error.to_string())?;
    let count = stream.read_u8().await.map_err(|error| error.to_string())?;
    if count == 0 {
        return Err(format!(
            "{address}: {greeting}; the server refused the connection"
        ));
    }
    let mut kinds = vec![0u8; usize::from(count.min(64))];
    stream
        .read_exact(&mut kinds)
        .await
        .map_err(|error| error.to_string())?;
    let mut lines = vec![format!("{address}: {greeting}")];
    for kind in kinds {
        lines.push(format!("  security type {kind}: {}", security_name(kind)));
    }
    lines.push(format!(
        "  client supports: {}",
        [1u8, 2, 18, 19, 30]
            .iter()
            .map(|kind| format!("{kind} ({})", security_name(*kind)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    Ok(lines)
}

/// Asks an RDP server which security protocol it picks for this client. This is
/// the X.224 connection request every RDP client starts with (MS-RDPBCGR 2.2.1.1).
async fn rdp(address: SocketAddr, mut stream: TcpStream) -> Result<Vec<String>, String> {
    // TPKT header, X.224 connection request, negotiation request for TLS, CredSSP and
    // CredSSP with early user authorization.
    let request = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x0b, 0x00, 0x00, 0x00,
    ];
    let _ = stream.write_all(&request).await;
    let mut reply = [0u8; 64];
    let mut len = 0usize;
    // Read the TPKT packet: its header carries the total length.
    let filled = loop {
        let got = match tokio::time::timeout(TIMEOUT, stream.read(&mut reply[len..])).await {
            Ok(Ok(0)) => break len,
            Ok(Ok(n)) => n,
            Ok(Err(error)) => return Err(format!("{address}: not an RDP server ({error})")),
            Err(_) => {
                return Err(format!(
                    "{address}: timed out waiting for the X.224 response"
                ));
            }
        };
        len += got;
        if len >= 4 && reply[0] == 3 && usize::from(u16::from_be_bytes([reply[2], reply[3]])) <= len
        {
            break len;
        }
        if len == reply.len() {
            break len;
        }
    };
    let reply = &reply[..filled];
    if reply.len() < 11 || reply[0] != 0x03 || reply[5] != 0xd0 {
        return Err(format!(
            "{address}: not an RDP server (unexpected X.224 reply {reply:02x?})"
        ));
    }
    if reply[5] == 0xf0 || reply[5] == 0xd1 || reply.len() < 19 {
        return Err(format!(
            "{address}: RDP server without protocol negotiation {reply:02x?}"
        ));
    }
    let negotiation_type = reply[11];
    let selected = u32::from_le_bytes([reply[15], reply[16], reply[17], reply[18]]);
    match negotiation_type {
        // RDP_NEG_RSP: the server picked one of the requested protocols.
        2 => Ok(vec![
            format!(
                "{address}: RDP server, selected protocol {selected} ({})",
                rdp_protocol_name(selected)
            ),
            "  client requests: TLS, CredSSP / NLA, CredSSP with early user authorization"
                .to_string(),
        ]),
        // RDP_NEG_FAILURE: `selected` is a failure code, not a protocol.
        3 => Err(format!(
            "{address}: RDP server, refuses the requested protocols: {} ({reply:02x?})",
            rdp_negotiation_failure(selected)
        )),
        _ => Err(format!(
            "{address}: RDP server, unknown negotiation response type {negotiation_type} ({reply:02x?})"
        )),
    }
}

fn security_name(kind: u8) -> &'static str {
    match kind {
        1 => "none",
        2 => "VNC authentication (password)",
        5 => "RSA-AES",
        6 => "RSA-AES without session encryption",
        13 => "RSA-AES two-step",
        16 => "Tight",
        18 => "TLS without server authentication (anonymous)",
        19 => "VeNCrypt (sub-types carry the authentication)",
        22 => "XVP",
        30 => "Apple Remote Desktop (Diffie-Hellman, user + password)",
        33 => "Apple RSA (credentials or SRP sealed to the Mac's RSA key)",
        35 => "Apple Kerberos (GSS-API)",
        36 => "Apple SRP (user + password)",
        113 => "MSLogon",
        129 => "RSA-AES-256",
        130 => "RSA-AES-256 without session encryption",
        133 => "RSA-AES-256 two-step",
        _ => "unknown",
    }
}

/// Selected protocol of an X.224 negotiation response (MS-RDPBCGR 2.2.1.2).
fn rdp_protocol_name(selected: u32) -> &'static str {
    match selected {
        0 => "standard RDP security (no TLS)",
        1 => "TLS",
        2 => "CredSSP / NLA",
        4 => "RDSTLS",
        8 => "CredSSP / NLA with early user authorization",
        _ => "unknown",
    }
}

/// Why an X.224 negotiation failure refused the requested protocols
/// (MS-RDPBCGR 2.2.1.2, `RDP_NEG_FAILURE`).
fn rdp_negotiation_failure(code: u32) -> &'static str {
    match code {
        1 => "the server requires TLS",
        2 => "the server does not allow TLS",
        3 => "the server has no certificate for TLS",
        4 => "inconsistent negotiation flags",
        5 => "the server requires CredSSP / NLA",
        6 => "the server requires TLS with CredSSP / NLA",
        _ => "unknown failure code",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Accepts one connection on a loopback port and hands it to `talk`.
    async fn serve<F>(talk: F) -> SocketAddr
    where
        F: FnOnce(TcpStream) -> BoxFuture<'static> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            talk(stream).await;
        });
        address
    }

    type BoxFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

    #[tokio::test]
    async fn an_rfb_server_reports_its_greeting_and_security_types() {
        let address = serve(|mut stream| {
            Box::pin(async move {
                stream.write_all(b"RFB 003.008\n").await.unwrap();
                let mut version = [0u8; 12];
                stream.read_exact(&mut version).await.unwrap();
                assert_eq!(&version, b"RFB 003.008\n");
                stream.write_all(&[2, 1, 2]).await.unwrap();
            })
        })
        .await;
        let lines = probe("127.0.0.1", address.port(), Protocol::Ard)
            .await
            .unwrap();
        assert_eq!(
            lines,
            [
                format!("{address}: RFB 003.008"),
                "  security type 1: none".to_string(),
                "  security type 2: VNC authentication (password)".to_string(),
                "  client supports: 1 (none), 2 (VNC authentication (password)), 18 (TLS without server authentication (anonymous)), 19 (VeNCrypt (sub-types carry the authentication)), 30 (Apple Remote Desktop (Diffie-Hellman, user + password))".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn an_rdp_server_reports_the_protocol_it_selects() {
        // TPKT and X.224 connection confirm carrying an RDP_NEG_RSP for TLS.
        let address = serve(|mut stream| {
            Box::pin(async move {
                let mut request = [0u8; 19];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[0x03, 0x00, 0x00, 0x13]);
                // TPKT, X.224 connection confirm (code 0xd0), RDP_NEG_RSP selecting TLS.
                stream
                    .write_all(&[
                        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
                        0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
                    ])
                    .await
                    .unwrap();
            })
        })
        .await;
        let lines = probe("127.0.0.1", address.port(), Protocol::Rdp)
            .await
            .unwrap();
        assert_eq!(
            lines,
            [
                format!("{address}: RDP server, selected protocol 1 (TLS)"),
                "  client requests: TLS, CredSSP / NLA, CredSSP with early user authorization"
                    .to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn a_closed_port_is_an_error_that_names_the_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let error = probe("127.0.0.1", address.port(), Protocol::Vnc)
            .await
            .unwrap_err();
        assert!(
            error.starts_with(&format!("{address}: cannot connect:")),
            "{error}"
        );
    }
}

//! Spawns `arc serve` and speaks MCP over stdio: initialize, then `tools/list`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// Kills and reaps the server when the test ends, whatever path it takes.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Sends requests line by line and returns the response with the given id.
fn round_trip(requests: &[serde_json::Value], want_id: u64) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Server(
        Command::new(env!("CARGO_BIN_EXE_arc"))
            .args(["serve", "--agent", "smoke"])
            .env("ARC_CONFIG_DIR", dir.path())
            .env("ARC_LOG", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.0.stdin.take().unwrap();
    let stdout = child.0.stdout.take().unwrap();
    for request in requests {
        writeln!(stdin, "{request}").unwrap();
    }
    for line in BufReader::new(stdout).lines() {
        let line = line.unwrap();
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if value["id"] == want_id {
            return value;
        }
    }
    panic!("no response for id {want_id}")
}

#[test]
fn stdio_server_initializes_and_lists_tools() {
    let initialize = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "smoke", "version": "0" } }
    });
    let initialized =
        serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let list = serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let response = round_trip(&[initialize.clone(), initialized, list], 2);
    let tools = response["result"]["tools"]
        .as_array()
        .expect("tools/list result");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    for expected in [
        "list_devices",
        "connect",
        "screenshot",
        "input",
        "wait_for_screen_change",
        "clipboard",
        "close_session",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected}; have {names:?}"
        );
    }
    let list_devices = tools
        .iter()
        .find(|tool| tool["name"] == "list_devices")
        .unwrap();
    assert_eq!(list_devices["annotations"]["readOnlyHint"], true);
    let input = tools.iter().find(|tool| tool["name"] == "input").unwrap();
    assert_eq!(input["annotations"]["destructiveHint"], true);

    let response = round_trip(&[initialize], 1);
    assert_eq!(
        response["result"]["serverInfo"]["name"],
        "ai-remote-computer"
    );
}

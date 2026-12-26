//! Accessibility bridge (`arc-node`) wire protocol and client.
//!
//! Defines a platform-neutral UI tree model mirroring UI Automation (Windows),
//! NSAccessibility / AXUIElement (macOS), and AT-SPI (Linux). A lightweight `arc-node`
//! helper on the target host serves newline-delimited JSON requests over TCP or Unix socket.

use std::time::Duration;

use arc_core::coords::Rect;
use arc_core::error::{Error, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Platform backend providing the accessibility tree on the target machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessibilityPlatform {
    UiAutomation,
    NsAccessibility,
    AtSpi,
}

/// Structured UI element in the target's accessibility tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub bounds: Option<Rect>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub focused: bool,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub children: Vec<UiNode>,
}

impl UiNode {
    /// Finds the first node matching a role (optional) and case-insensitive substring of `name`.
    pub fn find(&self, role: Option<&str>, name_contains: &str) -> Option<&UiNode> {
        let needle = name_contains.to_ascii_lowercase();
        let role_ok = role
            .map(|r| self.role.eq_ignore_ascii_case(r))
            .unwrap_or(true);
        let name_ok = needle.is_empty() || self.name.to_ascii_lowercase().contains(&needle);
        if role_ok && name_ok {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find(role, name_contains) {
                return Some(found);
            }
        }
        None
    }

    /// Counts all nodes in the subtree rooted at `self`.
    pub fn node_count(&self) -> usize {
        1 + self.children.iter().map(UiNode::node_count).sum::<usize>()
    }
}

/// Wire request sent from `arc` to an `arc-node` accessibility helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NodeRequest {
    Ping,
    GetTree {
        #[serde(default)]
        max_depth: Option<u32>,
    },
    Click {
        id: String,
    },
    SetValue {
        id: String,
        value: String,
    },
    Focus {
        id: String,
    },
    PerformAction {
        id: String,
        action: String,
    },
}

/// Wire response returned by an `arc-node` accessibility helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NodeResponse {
    Pong {
        platform: AccessibilityPlatform,
        version: String,
    },
    Tree {
        root: UiNode,
    },
    Ok,
    Error {
        message: String,
    },
}

/// Async JSON-lines client for talking to a remote `arc-node` daemon over TCP.
pub struct NodeClient {
    addr: String,
    timeout: Duration,
}

impl NodeClient {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            timeout: Duration::from_secs(10),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends one [`NodeRequest`] and decodes the single-line JSON [`NodeResponse`].
    pub async fn request(&self, req: &NodeRequest) -> Result<NodeResponse> {
        let mut line = serde_json::to_string(req)
            .map_err(|e| Error::InvalidArgument(format!("serialize arc-node request: {e}")))?;
        line.push('\n');

        let stream = tokio::time::timeout(self.timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| Error::Timeout(format!("arc-node connect timed out ({})", self.addr)))?
            .map_err(|e| Error::ConnectionClosed(format!("arc-node connect failed: {e}")))?;

        let (reader, mut writer) = stream.into_split();
        writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| Error::ConnectionClosed(format!("arc-node write failed: {e}")))?;
        writer
            .flush()
            .await
            .map_err(|e| Error::ConnectionClosed(format!("arc-node flush failed: {e}")))?;

        let mut buf = String::new();
        let n = tokio::time::timeout(self.timeout, BufReader::new(reader).read_line(&mut buf))
            .await
            .map_err(|_| Error::Timeout("arc-node response timed out".into()))?
            .map_err(|e| Error::ConnectionClosed(format!("arc-node read failed: {e}")))?;
        if n == 0 {
            return Err(Error::ConnectionClosed("arc-node closed connection".into()));
        }
        serde_json::from_str(&buf)
            .map_err(|e| Error::Protocol(format!("invalid arc-node response: {e}")))
    }

    pub async fn ping(&self) -> Result<(AccessibilityPlatform, String)> {
        match self.request(&NodeRequest::Ping).await? {
            NodeResponse::Pong { platform, version } => Ok((platform, version)),
            NodeResponse::Error { message } => Err(Error::Backend(message)),
            other => Err(Error::Protocol(format!(
                "unexpected arc-node ping response: {other:?}"
            ))),
        }
    }

    pub async fn get_tree(&self, max_depth: Option<u32>) -> Result<UiNode> {
        match self.request(&NodeRequest::GetTree { max_depth }).await? {
            NodeResponse::Tree { root } => Ok(root),
            NodeResponse::Error { message } => Err(Error::Backend(message)),
            other => Err(Error::Protocol(format!(
                "unexpected arc-node tree response: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ui_node_find_and_count() {
        let tree = UiNode {
            id: "root".into(),
            role: "window".into(),
            name: "Settings".into(),
            value: None,
            bounds: Some(Rect {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            }),
            enabled: true,
            focused: false,
            actions: vec![],
            children: vec![UiNode {
                id: "btn-1".into(),
                role: "button".into(),
                name: "Save Changes".into(),
                value: None,
                bounds: None,
                enabled: true,
                focused: false,
                actions: vec!["press".into()],
                children: vec![],
            }],
        };
        assert_eq!(tree.node_count(), 2);
        let found = tree.find(Some("button"), "save");
        assert_eq!(found.map(|n| n.id.as_str()), Some("btn-1"));
    }

    #[test]
    fn wire_round_trip() {
        let req = NodeRequest::SetValue {
            id: "input-1".into(),
            value: "hello".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let decoded: NodeRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, req);

        let resp = NodeResponse::Pong {
            platform: AccessibilityPlatform::NsAccessibility,
            version: "0.6.0".into(),
        };
        let rjson = serde_json::to_string(&resp).unwrap();
        let rdec: NodeResponse = serde_json::from_str(&rjson).unwrap();
        assert_eq!(rdec, resp);
    }
}

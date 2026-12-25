//! Remote desktop protocols and their defaults.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// VNC / RFB (RFC 6143): Linux, QEMU, Proxmox, IPMI, Docker, xrdp-style setups.
    Vnc,
    /// macOS Screen Sharing (RFB with Apple Remote Desktop authentication).
    Ard,
    /// Windows Remote Desktop (MS-RDPBCGR).
    Rdp,
    /// RustDesk through an external `headless-client` sidecar.
    Rustdesk,
    /// Plain SSH: terminal and file access with no remote display.
    Ssh,
    /// Android device over ADB (`screencap` frames, `input` events).
    Android,
}

impl Protocol {
    /// Port used when an endpoint does not specify one.
    pub fn default_port(self) -> Option<u16> {
        match self {
            Protocol::Vnc | Protocol::Ard => Some(5900),
            Protocol::Rdp => Some(3389),
            Protocol::Rustdesk => None,
            Protocol::Ssh => Some(22),
            Protocol::Android => None,
        }
    }

    /// One-line hint for humans picking a protocol.
    pub fn describe(self) -> &'static str {
        match self {
            Protocol::Vnc => "VNC (RFB 6143)",
            Protocol::Ard => "macOS Screen Sharing (Apple Remote Desktop auth)",
            Protocol::Rdp => "Windows Remote Desktop",
            Protocol::Rustdesk => "RustDesk via headless-client sidecar",
            Protocol::Ssh => "SSH (terminal and files, no display)",
            Protocol::Android => "Android device over ADB",
        }
    }

    pub fn all() -> [Protocol; 6] {
        [
            Protocol::Vnc,
            Protocol::Ard,
            Protocol::Rdp,
            Protocol::Rustdesk,
            Protocol::Ssh,
            Protocol::Android,
        ]
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Protocol::Vnc => "vnc",
            Protocol::Ard => "ard",
            Protocol::Rdp => "rdp",
            Protocol::Rustdesk => "rustdesk",
            Protocol::Ssh => "ssh",
            Protocol::Android => "android",
        };
        f.write_str(name)
    }
}

impl FromStr for Protocol {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "vnc" | "rfb" => Ok(Protocol::Vnc),
            "ard" | "mac" | "screensharing" | "screen-sharing" => Ok(Protocol::Ard),
            "rdp" => Ok(Protocol::Rdp),
            "rustdesk" => Ok(Protocol::Rustdesk),
            "ssh" | "sftp" => Ok(Protocol::Ssh),
            "android" | "adb" => Ok(Protocol::Android),
            other => Err(Error::InvalidArgument(format!(
                "unknown protocol {other:?} (expected vnc, ard, rdp, rustdesk, ssh or android)"
            ))),
        }
    }
}

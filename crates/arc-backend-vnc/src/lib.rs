//! Pure-Rust VNC client (RFB 3.3 / 3.7 / 3.8, RFC 6143) used for both `vnc`
//! and `ard` (macOS Screen Sharing) devices.
//!
//! Encodings: Raw, CopyRect, Hextile, Zlib and ZRLE, plus the DesktopSize,
//! ExtendedDesktopSize, LastRect and ExtendedClipboard pseudo-encodings.
//! Authentication: None, VNC Authentication (DES) and Apple's Diffie-Hellman
//! "ARD" user/password scheme (security type 30).

mod auth;
mod client;
mod decode;
mod keysym;
mod rfb;

#[cfg(test)]
mod tests;

pub use crate::auth::SecurityPreference;
pub use client::{VncBackend, VncFactory};

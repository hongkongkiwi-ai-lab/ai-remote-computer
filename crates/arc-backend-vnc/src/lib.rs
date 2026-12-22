//! Pure-Rust VNC client (RFB 3.3 / 3.7 / 3.8, RFC 6143) used for both `vnc`
//! and `ard` (macOS Screen Sharing) devices.
//!
//! Encodings: Raw, CopyRect, Hextile, Zlib and ZRLE, plus the DesktopSize,
//! ExtendedDesktopSize, LastRect and ExtendedClipboard pseudo-encodings.
//! Authentication: None, VNC Authentication (DES) and Apple's Diffie-Hellman
//! "ARD" user/password scheme (security type 30), over TCP or over TLS negotiated
//! with VeNCrypt (security type 19) or anonymous TLS (type 18).

#[doc(hidden)]
pub mod auth;
#[doc(hidden)]
pub mod client;
#[doc(hidden)]
pub mod decode;
mod keysym;
#[doc(hidden)]
pub mod rfb;
mod tls;

#[cfg(test)]
mod tests;

pub use crate::auth::SecurityPreference;
pub use client::{VncBackend, VncFactory};

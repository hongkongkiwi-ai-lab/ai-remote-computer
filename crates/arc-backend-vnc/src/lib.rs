//! Pure-Rust VNC client (RFB 3.3 / 3.7 / 3.8, RFC 6143) used for both `vnc`
//! and `ard` (macOS Screen Sharing) devices.
//!
//! Encodings: Raw, CopyRect, Hextile, Zlib, Tight (without JPEG) and ZRLE, plus the DesktopSize,
//! ExtendedDesktopSize, LastRect and ExtendedClipboard pseudo-encodings.
//! Authentication: None, VNC Authentication (DES) and Apple's logins for macOS Screen
//! Sharing, the Diffie-Hellman "ARD" scheme (security type 30), the RSA envelope (33) and
//! SRP (36), over TCP or over TLS negotiated with VeNCrypt (security type 19) or anonymous
//! TLS (type 18). After the RSA and SRP logins the session runs in Apple's encrypted record
//! layer (`record`).

mod apple;
#[doc(hidden)]
pub mod auth;
#[doc(hidden)]
pub mod client;
#[doc(hidden)]
pub mod decode;
#[doc(hidden)]
pub mod keysym;
pub mod ra2;
#[doc(hidden)]
pub mod record;
#[doc(hidden)]
pub mod rfb;
#[doc(hidden)]
pub mod tight;
mod tls;
pub mod ws;

#[cfg(test)]
mod tests;

pub use crate::auth::SecurityPreference;
pub use client::{VncBackend, VncFactory};

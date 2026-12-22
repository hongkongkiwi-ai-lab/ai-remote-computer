//! Encrypted device store and master-key resolution.
//!
//! Every device is one record in a single JSON document encrypted with
//! XChaCha20-Poly1305 and written atomically with owner-only permissions. The
//! key comes from, in order: `ARC_MASTER_KEY` (base64, 32 bytes),
//! `ARC_MASTER_KEY_FILE`, `ARC_MASTER_KEY_CMD`, or a key file in the config
//! directory that is created on first use.

mod key;
mod store;

pub use key::{KEYCHAIN_KEYWORD, KeyBackend, KeySource, MasterKey};
pub use store::{Device, DeviceStore, DeviceSummary, StoreError};

use std::path::PathBuf;

/// Directory for user-level files: `ARC_CONFIG_DIR`, else the platform config dir + `ai-remote-computer`.
pub fn config_dir() -> std::io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("ARC_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let base = dirs::config_dir().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no configuration directory on this platform",
        )
    })?;
    Ok(base.join("ai-remote-computer"))
}

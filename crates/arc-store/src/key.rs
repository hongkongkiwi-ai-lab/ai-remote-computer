//! Master key resolution.
//!
//! Resolution order: `ARC_MASTER_KEY` (base64, 32 bytes, or `keychain` or
//! `file` to name a store), `ARC_MASTER_KEY_FILE`, `ARC_MASTER_KEY_CMD`, then
//! `master.key` in the config directory, created with mode 0600 on first use.
//! `ARC_MASTER_KEY=keychain` keeps the key in the OS keychain on macOS and
//! Windows. That is opt-in: an unsigned binary that is rebuilt or upgraded
//! makes macOS ask again before it may read the item, which would hang an
//! unattended agent.

use std::fmt;
use std::path::{Path, PathBuf};

use base64::Engine;
use zeroize::Zeroize;

use crate::StoreError;

pub const KEY_ENV: &str = "ARC_MASTER_KEY";
pub const KEY_FILE_ENV: &str = "ARC_MASTER_KEY_FILE";
pub const KEY_CMD_ENV: &str = "ARC_MASTER_KEY_CMD";
/// Name of the key file inside the configuration directory.
pub const KEY_FILE_NAME: &str = "master.key";
/// Keychain service and account names for the master key.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub const KEYCHAIN_SERVICE: &str = "ai-remote-computer";
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub const KEYCHAIN_ACCOUNT: &str = "master-key";
/// Set `ARC_MASTER_KEY` to this to keep the master key in the OS keychain.
pub const KEYCHAIN_KEYWORD: &str = "keychain";

/// Where the master key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    Env,
    File(PathBuf),
    Command,
    /// Generated now and stored in this file (mode 0600).
    Generated(PathBuf),
    /// Ephemeral: not persisted anywhere.
    Ephemeral,
    /// The OS keychain (`ARC_MASTER_KEY=keychain`).
    Keychain,
}

impl fmt::Display for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySource::Env => write!(f, "environment variable {KEY_ENV}"),
            KeySource::File(path) => write!(f, "key file {}", path.display()),
            KeySource::Command => write!(f, "command from {KEY_CMD_ENV}"),
            KeySource::Generated(path) => write!(f, "new key file {}", path.display()),
            KeySource::Ephemeral => f.write_str("an ephemeral key"),
            KeySource::Keychain => f.write_str("the OS keychain"),
        }
    }
}

/// A 256-bit key, wiped on drop.
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(text: &str) -> Result<Self, StoreError> {
        let mut decoded = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| StoreError::Key("the master key is not valid base64".into()))?;
        let key: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Key("the master key must be exactly 32 bytes".into()))?;
        decoded.zeroize();
        Ok(Self(key))
    }

    pub fn random() -> Result<Self, StoreError> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|e| StoreError::Key(format!("random source unavailable: {e}")))?;
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }

    /// Resolves the key with the precedence documented on the crate.
    pub fn resolve(config_dir: &Path) -> Result<(Self, KeySource), StoreError> {
        Self::resolve_with(config_dir, KeyBackend::Auto)
    }

    /// Like [`MasterKey::resolve`], with the default store chosen by the
    /// caller instead of the platform (tests use this).
    pub fn resolve_with(
        config_dir: &Path,
        backend: KeyBackend,
    ) -> Result<(Self, KeySource), StoreError> {
        if let Some(text) = std::env::var(KEY_ENV).ok().filter(|v| !v.trim().is_empty()) {
            return match text.trim() {
                KEYCHAIN_KEYWORD => Self::from_keychain(),
                "file" => Self::from_default_file(config_dir),
                _ => Ok((Self::from_base64(&text)?, KeySource::Env)),
            };
        }
        if let Some(path) = std::env::var_os(KEY_FILE_ENV).filter(|v| !v.is_empty()) {
            let path = PathBuf::from(path);
            let key = Self::from_base64(&read_key_file(&path)?)?;
            return Ok((key, KeySource::File(path)));
        }
        if let Some(command) = std::env::var(KEY_CMD_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            let key = Self::from_base64(&run_key_command(&command)?)?;
            return Ok((key, KeySource::Command));
        }
        match backend {
            KeyBackend::Auto | KeyBackend::File => Self::from_default_file(config_dir),
            KeyBackend::Keychain => Self::from_keychain(),
        }
    }

    fn from_default_file(config_dir: &Path) -> Result<(Self, KeySource), StoreError> {
        let path = config_dir.join(KEY_FILE_NAME);
        match read_key_file(&path) {
            Ok(text) => Ok((Self::from_base64(&text)?, KeySource::File(path))),
            Err(StoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::random()?;
                write_new_key_file(&path, &key.to_base64())?;
                Ok((key, KeySource::Generated(path)))
            }
            Err(error) => Err(error),
        }
    }

    /// Stores this key in the OS keychain, replacing any entry there.
    pub fn store_in_keychain(&self) -> Result<(), StoreError> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            use keyring::v1::Entry;
            Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
                .and_then(|entry| entry.set_password(&self.to_base64()))
                .map_err(|error| {
                    StoreError::Key(format!(
                        "cannot store the master key in the OS keychain: {error}"
                    ))
                })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Err(StoreError::Key(
                "the OS keychain is only used on macOS and Windows".into(),
            ))
        }
    }

    /// Whether the OS keychain currently holds a master key.
    pub fn keychain_has_key() -> bool {
        Self::from_keychain().is_ok()
    }

    /// Reads the key from the OS keychain, creating the entry on first use.
    /// Only macOS and Windows have a keychain this crate uses; elsewhere the
    /// key file and the `ARC_MASTER_KEY_CMD` hook (for `secret-tool` and
    /// friends) are the options.
    fn from_keychain() -> Result<(Self, KeySource), StoreError> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            use keyring::v1::Entry;
            let entry = Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT).map_err(|error| {
                StoreError::Key(format!("the OS keychain is unavailable: {error}"))
            })?;
            match entry.get_password() {
                Ok(text) => Ok((Self::from_base64(&text)?, KeySource::Keychain)),
                Err(keyring::v1::Error::NoEntry) => {
                    let key = Self::random()?;
                    entry.set_password(&key.to_base64()).map_err(|error| {
                        StoreError::Key(format!(
                            "cannot store the master key in the OS keychain: {error}"
                        ))
                    })?;
                    Ok((key, KeySource::Keychain))
                }
                Err(error) => Err(StoreError::Key(format!(
                    "cannot read the master key from the OS keychain: {error}"
                ))),
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Err(StoreError::Key(
                "the OS keychain is only used on macOS and Windows; use a key file or ARC_MASTER_KEY_CMD".into(),
            ))
        }
    }
}

/// Where [`MasterKey::resolve_with`] looks when the environment names nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyBackend {
    #[default]
    Auto,
    File,
    Keychain,
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

fn read_key_file(path: &Path) -> Result<String, StoreError> {
    let bytes = std::fs::read(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| StoreError::Key(format!("{} is not UTF-8", path.display())))?;
    Ok(text.trim().to_string())
}

/// Creates `path` with mode 0600, failing if it already exists.
fn write_new_key_file(path: &Path, text: &str) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| StoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let io = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = options.open(path).map_err(io)?;
    std::io::Write::write_all(&mut file, text.as_bytes()).map_err(io)?;
    std::io::Write::write_all(&mut file, b"\n").map_err(io)?;
    Ok(())
}

fn run_key_command(command: &str) -> Result<String, StoreError> {
    let (program, flag) = if cfg!(windows) {
        ("cmd", "/C")
    } else {
        ("sh", "-c")
    };
    let output = std::process::Command::new(program)
        .arg(flag)
        .arg(command)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| StoreError::Key(format!("{KEY_CMD_ENV} could not be started: {e}")))?;
    let mut stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let failure = if !output.status.success() {
        Some(StoreError::Key(format!(
            "{KEY_CMD_ENV} exited with {}",
            output.status
        )))
    } else {
        // Validate before handing anything out, so a broken hook fails loudly.
        MasterKey::from_base64(&stdout).err()
    };
    match failure {
        Some(error) => {
            stdout.zeroize();
            Err(error)
        }
        None => Ok(stdout),
    }
}

#[cfg(all(test, target_os = "macos"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Writes, reads back and removes the real keychain item; opt in with
    /// `cargo test -p arc-store keychain -- --ignored`.
    #[test]
    #[ignore = "touches the user's login keychain"]
    fn keychain_round_trip() {
        keyring::v1::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
            .unwrap()
            .delete_credential()
            .ok();
        let (first, source) = MasterKey::from_keychain().unwrap();
        assert_eq!(source, KeySource::Keychain);
        let (second, _) = MasterKey::from_keychain().unwrap();
        assert_eq!(first.as_bytes(), second.as_bytes());
        keyring::v1::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
            .unwrap()
            .delete_credential()
            .unwrap();
    }
}

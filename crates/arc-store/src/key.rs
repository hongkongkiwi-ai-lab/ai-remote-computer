//! Master key resolution.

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
}

impl fmt::Display for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySource::Env => write!(f, "environment variable {KEY_ENV}"),
            KeySource::File(path) => write!(f, "key file {}", path.display()),
            KeySource::Command => write!(f, "command from {KEY_CMD_ENV}"),
            KeySource::Generated(path) => write!(f, "new key file {}", path.display()),
            KeySource::Ephemeral => f.write_str("an ephemeral key"),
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
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| StoreError::Key("the master key is not valid base64".into()))?;
        let key: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Key("the master key must be exactly 32 bytes".into()))?;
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
        if let Some(text) = std::env::var(KEY_ENV).ok().filter(|v| !v.trim().is_empty()) {
            return Ok((Self::from_base64(&text)?, KeySource::Env));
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

//! The encrypted device document.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use arc_core::{Endpoint, Protocol};
use base64::Engine;
use chacha20poly1305::aead::{AeadInOut, KeyInit, Tag};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::key::MasterKey;

const FORMAT_VERSION: u32 = 1;
/// Bound into every ciphertext so a file cannot be replayed as another format.
const AAD: &[u8] = b"arc-device-store-v1";
const MAX_FILE_BYTES: u64 = 16 << 20;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot read or write {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("device store {path} is corrupt: {reason}")]
    Corrupt { path: PathBuf, reason: String },
    #[error("{path} was encrypted with a different master key")]
    WrongKey { path: PathBuf },
    #[error("invalid device: {0}")]
    Invalid(String),
    #[error("device not found: {0}")]
    NotFound(String),
    #[error("master key unavailable: {0}")]
    Key(String),
}

/// A saved remote display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    #[serde(flatten)]
    pub endpoint: Endpoint,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Device {
    pub fn new(name: impl Into<String>, endpoint: Endpoint) -> Result<Self, StoreError> {
        let name = name.into();
        validate_name(&name)?;
        endpoint
            .validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        Ok(Self {
            name,
            endpoint,
            notes: None,
            tags: Vec::new(),
        })
    }

    /// Everything about the device except its password.
    pub fn summary(&self) -> DeviceSummary {
        DeviceSummary {
            name: self.name.clone(),
            protocol: self.endpoint.protocol,
            host: self.endpoint.host.clone(),
            port: self.endpoint.effective_port(),
            username: self.endpoint.username.clone(),
            has_password: self
                .endpoint
                .password
                .as_ref()
                .is_some_and(|p| !p.is_empty()),
            tags: self.tags.clone(),
        }
    }
}

fn validate_name(name: &str) -> Result<(), StoreError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(StoreError::Invalid(format!(
            "device name {name:?} must be 1-64 characters: letters, digits, '-', '_' or '.'"
        )))
    }
}

/// A device as shown to agents and humans: no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceSummary {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub has_password: bool,
    pub tags: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    devices: Vec<Device>,
}

/// The plaintext part of the file: everything except the devices.
#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u32,
    alg: String,
    nonce: String,
    /// Ciphertext with the 16-byte authentication tag appended, base64.
    ciphertext: String,
}

/// Devices kept in one encrypted file.
pub struct DeviceStore {
    path: PathBuf,
    cipher: XChaCha20Poly1305,
    devices: BTreeMap<String, Device>,
}

impl DeviceStore {
    /// Opens (or creates on first save) the store at `path`.
    pub fn open(path: PathBuf, key: &MasterKey) -> Result<Self, StoreError> {
        let mut store = Self {
            path,
            cipher: XChaCha20Poly1305::new(&Key::from(*key.as_bytes())),
            devices: BTreeMap::new(),
        };
        match fs::metadata(&store.path) {
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                return Err(StoreError::Corrupt {
                    path: store.path.clone(),
                    reason: "file is unexpectedly large".into(),
                });
            }
            _ => {}
        }
        match fs::read(&store.path) {
            Ok(bytes) => store.load(&bytes)?,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(StoreError::Io {
                    path: store.path.clone(),
                    source,
                });
            }
        }
        Ok(store)
    }

    /// Opens `devices.enc` in the user's configuration directory with the key
    /// resolved by [`MasterKey::resolve`].
    pub fn open_default() -> Result<Self, StoreError> {
        let dir = crate::config_dir().map_err(|source| StoreError::Io {
            path: PathBuf::new(),
            source,
        })?;
        let (key, source) = MasterKey::resolve(&dir)?;
        tracing::debug!(key_source = %source, "device store unlocked");
        Self::open(dir.join("devices.enc"), &key)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Vec<DeviceSummary> {
        self.devices.values().map(Device::summary).collect()
    }

    pub fn names(&self) -> Vec<String> {
        self.devices.keys().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Result<&Device, StoreError> {
        self.devices
            .get(name)
            .ok_or_else(|| StoreError::NotFound(name.to_string()))
    }

    /// Connection settings for `name`, including the password.
    pub fn endpoint(&self, name: &str) -> Result<Endpoint, StoreError> {
        Ok(self.get(name)?.endpoint.clone())
    }

    /// Adds or replaces a device and saves.
    pub fn upsert(&mut self, device: Device) -> Result<(), StoreError> {
        validate_name(&device.name)?;
        device
            .endpoint
            .validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        self.devices.insert(device.name.clone(), device);
        self.save()
    }

    /// Removes a device and saves. `false` when there was nothing to remove.
    pub fn remove(&mut self, name: &str) -> Result<bool, StoreError> {
        let removed = self.devices.remove(name).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    fn load(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let corrupt = |reason: &str| StoreError::Corrupt {
            path: self.path.clone(),
            reason: reason.to_string(),
        };
        let envelope: Envelope =
            serde_json::from_slice(bytes).map_err(|_| corrupt("not a device store file"))?;
        if envelope.version != FORMAT_VERSION || envelope.alg != "xchacha20poly1305" {
            return Err(corrupt("unsupported format version"));
        }
        let engine = base64::engine::general_purpose::STANDARD;
        let nonce_bytes = engine
            .decode(&envelope.nonce)
            .map_err(|_| corrupt("nonce is not base64"))?;
        let nonce = XNonce::try_from(&nonce_bytes[..])
            .map_err(|_| corrupt("nonce has the wrong length"))?;
        let mut plaintext = engine
            .decode(&envelope.ciphertext)
            .map_err(|_| corrupt("ciphertext is not base64"))?;
        let Some(body_len) = plaintext.len().checked_sub(16).filter(|n| *n > 0) else {
            plaintext.zeroize();
            return Err(corrupt("ciphertext is too short"));
        };
        let (ciphertext, tag) = plaintext.split_at_mut(body_len);
        let tag = Tag::<XChaCha20Poly1305>::try_from(&tag[..])
            .map_err(|_| corrupt("tag has the wrong length"))?;
        let decrypted = self
            .cipher
            .decrypt_inout_detached(&nonce, AAD, ciphertext.into(), &tag);
        plaintext.truncate(body_len);
        if decrypted.is_err() {
            plaintext.zeroize();
            return Err(StoreError::WrongKey {
                path: self.path.clone(),
            });
        }
        let document = serde_json::from_slice::<Document>(&plaintext)
            .map_err(|_| corrupt("decrypted document is not valid"));
        plaintext.zeroize();
        let document = document?;
        if document.version != FORMAT_VERSION {
            return Err(corrupt("unsupported document version"));
        }
        self.devices = document
            .devices
            .into_iter()
            .map(|device| (device.name.clone(), device))
            .collect();
        Ok(())
    }

    fn save(&self) -> Result<(), StoreError> {
        let document = Document {
            version: FORMAT_VERSION,
            devices: self.devices.values().cloned().collect(),
        };
        let mut plaintext =
            serde_json::to_vec(&document).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| StoreError::Key(format!("random source unavailable: {e}")))?;
        let nonce = XNonce::from(nonce_bytes);
        let encrypted = self
            .cipher
            .encrypt_inout_detached(&nonce, AAD, plaintext.as_mut_slice().into())
            .map_err(|e| StoreError::Invalid(format!("encryption failed: {e}")));
        match encrypted {
            Ok(tag) => plaintext.extend_from_slice(&tag),
            Err(error) => {
                plaintext.zeroize();
                return Err(error);
            }
        }
        let engine = base64::engine::general_purpose::STANDARD;
        let envelope = Envelope {
            version: FORMAT_VERSION,
            alg: "xchacha20poly1305".into(),
            nonce: engine.encode(nonce_bytes),
            ciphertext: engine.encode(&plaintext),
        };
        plaintext.zeroize();
        let json =
            serde_json::to_vec_pretty(&envelope).map_err(|e| StoreError::Invalid(e.to_string()))?;
        write_private(&self.path, &json)
    }
}

impl Drop for DeviceStore {
    fn drop(&mut self) {
        for device in self.devices.values_mut() {
            device.endpoint.password = None;
        }
    }
}

/// Writes `bytes` to a private temporary file next to `path`, then renames it
/// into place so a crash never leaves a half-written store.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let io = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir).map_err(io)?;
    // `tempfile` opens with O_EXCL and mode 0600.
    let mut file = tempfile::Builder::new()
        .prefix(".devices-")
        .tempfile_in(&dir)
        .map_err(io)?;
    file.write_all(bytes).map_err(io)?;
    file.as_file().sync_all().map_err(io)?;
    file.persist(path).map_err(|error| StoreError::Io {
        path: path.to_path_buf(),
        source: error.error,
    })?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;
    use crate::KeySource;
    use arc_core::SecretString;

    fn device(name: &str, host: &str) -> Device {
        let mut endpoint = Endpoint::new(Protocol::Vnc, host);
        endpoint.password = Some(SecretString::new("hunter2"));
        Device::new(name, endpoint).unwrap()
    }

    #[test]
    fn devices_round_trip_through_an_encrypted_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("devices.enc");
        let key = MasterKey::random().unwrap();
        {
            let mut store = DeviceStore::open(path.clone(), &key).unwrap();
            assert!(store.list().is_empty());
            store.upsert(device("nas", "192.168.1.10")).unwrap();
            store.upsert(device("office-pc", "192.168.1.20")).unwrap();
            assert_eq!(
                store
                    .get("nas")
                    .unwrap()
                    .endpoint
                    .password
                    .as_ref()
                    .unwrap()
                    .expose(),
                "hunter2"
            );
            assert!(!store.remove("ghost").unwrap());
        }
        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("192.168.1.10"),
            "hosts must not be stored in plain text"
        );
        assert!(!text.contains("hunter2"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let store = DeviceStore::open(path.clone(), &key).unwrap();
        let names: Vec<_> = store.list().into_iter().map(|d| d.name).collect();
        assert_eq!(names, ["nas", "office-pc"]);
        assert!(store.get("nas").unwrap().summary().has_password);
        assert_eq!(store.list()[0].port, Some(5900));

        assert!(matches!(
            DeviceStore::open(path.clone(), &MasterKey::random().unwrap()),
            Err(StoreError::WrongKey { .. })
        ));
        fs::write(&path, b"not json").unwrap();
        assert!(matches!(
            DeviceStore::open(path, &key),
            Err(StoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn rejects_invalid_devices() {
        let err = Device::new("bad name", Endpoint::new(Protocol::Vnc, "h"))
            .err()
            .unwrap();
        assert!(matches!(err, StoreError::Invalid(_)));
        let err = Device::new("pc", Endpoint::new(Protocol::Rdp, "h"))
            .err()
            .unwrap();
        assert!(
            matches!(err, StoreError::Invalid(_)),
            "rdp without a username: {err}"
        );
    }

    #[test]
    fn keys_round_trip_through_base64_without_leaking() {
        let key = MasterKey::random().unwrap();
        let round = MasterKey::from_base64(&format!("  {} \n", key.to_base64())).unwrap();
        assert_eq!(round.as_bytes(), key.as_bytes());
        assert!(
            MasterKey::from_base64("c2hvcnQ=").is_err(),
            "keys must be 32 bytes"
        );
        assert!(MasterKey::from_base64("***").is_err());
        assert_eq!(format!("{key:?}"), "MasterKey(<redacted>)");
    }

    #[test]
    fn a_fresh_config_directory_gets_a_private_key_file() {
        let env_taken = [
            crate::key::KEY_ENV,
            crate::key::KEY_FILE_ENV,
            crate::key::KEY_CMD_ENV,
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()));
        if env_taken {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (first, source) = MasterKey::resolve_with(dir.path(), crate::KeyBackend::File).unwrap();
        assert_eq!(
            source,
            KeySource::Generated(dir.path().join(crate::key::KEY_FILE_NAME))
        );
        let (second, source) =
            MasterKey::resolve_with(dir.path(), crate::KeyBackend::File).unwrap();
        assert_eq!(
            source,
            KeySource::File(dir.path().join(crate::key::KEY_FILE_NAME))
        );
        assert_eq!(first.as_bytes(), second.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(crate::key::KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}

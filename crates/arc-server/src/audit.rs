//! Append-only JSON-lines audit log of what every agent did.
//!
//! One line per action: who, over which transport, what, on which device or
//! session, whether it worked, how long it took and, when it did not work,
//! why. The file rotates at 5 MiB, keeping one previous file. Secrets never
//! appear in it: arguments are summarised, never copied.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::json;

const MAX_FILE_BYTES: u64 = 5 << 20;

/// One thing an agent did.
#[derive(Debug, Clone)]
pub struct AuditEntry<'a> {
    /// `mcp-stdio`, `mcp-http` or `rest`.
    pub transport: &'a str,
    pub agent: &'a str,
    /// Tool or route name.
    pub action: &'a str,
    /// Device or session the action targeted.
    pub target: &'a str,
    pub ok: bool,
    /// The error message; callers pass an `arc_core::Error` display, which never holds a secret.
    pub error: Option<&'a str>,
    pub duration_ms: u64,
}

/// Every entry is appended to the file by one writer at a time, so that
/// check, rotate and append always happen in that order.
pub struct AuditLog {
    path: PathBuf,
    /// Bytes written to the current file.
    state: tokio::sync::Mutex<u64>,
}

impl AuditLog {
    /// Opens (or creates) `path`.
    pub async fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let created = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;
        let written = created.metadata().await?.len();
        drop(created);
        Ok(Self {
            path: path.to_path_buf(),
            state: tokio::sync::Mutex::new(written),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one line. Logging never fails the action it describes: an
    /// unwritable log is reported and then skipped.
    pub async fn record(&self, entry: AuditEntry<'_>) {
        let redacted_target = arc_core::redact_secrets(entry.target);
        let redacted_error = entry.error.map(arc_core::redact_secrets);
        let mut line = json!({
            "ts": unix_ms(),
            "transport": entry.transport,
            "agent": entry.agent,
            "action": entry.action,
            "target": redacted_target,
            "ok": entry.ok,
            "error": redacted_error,
            "duration_ms": entry.duration_ms,
        })
        .to_string();
        line.push('\n');
        let mut written = self.state.lock().await;
        if *written >= MAX_FILE_BYTES {
            let previous = self.path.with_extension("log.1");
            if let Err(error) = tokio::fs::rename(&self.path, &previous).await {
                tracing::warn!(path = %self.path.display(), %error, "cannot rotate the audit log");
            } else {
                *written = 0;
            }
        }
        let path = self.path.clone();
        let appended =
            tokio::task::spawn_blocking(move || append_line(&path, line.as_bytes())).await;
        match appended {
            Ok(Ok(len)) => *written = len,
            Ok(Err(error)) => {
                tracing::warn!(path = %self.path.display(), %error, "cannot write to the audit log")
            }
            Err(join_error) => {
                tracing::warn!(path = %self.path.display(), %join_error, "cannot write to the audit log")
            }
        }
    }
}

/// Appends one line, after a newline when the file does not end with one, so
/// that a write cut short by a full disk cannot glue two entries together.
/// Returns the size of the file afterwards.
fn append_line(path: &Path, line: &[u8]) -> std::io::Result<u64> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    if file.metadata()?.len() > 0 {
        let mut last = [0u8; 1];
        file.seek(SeekFrom::End(-1))?;
        if matches!(file.read(&mut last), Ok(1)) && last[0] != b'\n' {
            file.write_all(b"\n")?;
        }
    }
    file.write_all(line)?;
    file.metadata().map(|metadata| metadata.len())
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn entry(agent: &'static str) -> AuditEntry<'static> {
        AuditEntry {
            transport: "rest",
            agent,
            action: "input",
            target: "s-1",
            ok: true,
            error: None,
            duration_ms: 1,
        }
    }

    #[tokio::test]
    async fn a_cut_line_is_not_glued_to_the_next_entry_and_a_full_file_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        // A write cut short by a full disk leaves no newline behind.
        std::fs::write(&path, "{\"partial\"").unwrap();
        let log = AuditLog::open(&path).await.unwrap();
        log.record(entry("a")).await;
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(lines[1]).unwrap()["agent"],
            "a"
        );
        // A full file is kept as the one previous file, then a new one starts.
        std::fs::write(&path, vec![b'x'; MAX_FILE_BYTES as usize]).unwrap();
        let log = AuditLog::open(&path).await.unwrap();
        log.record(entry("b")).await;
        let previous = dir.path().join("audit.log.1");
        assert_eq!(std::fs::metadata(&previous).unwrap().len(), MAX_FILE_BYTES);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1, "{text:?}");
    }

    #[tokio::test]
    async fn entries_are_json_lines_without_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let log = AuditLog::open(&path).await.unwrap();
        log.record(AuditEntry {
            transport: "rest",
            agent: "alice",
            action: "input",
            target: "s-1",
            ok: false,
            error: Some("session not found"),
            duration_ms: 3,
        })
        .await;
        log.record(AuditEntry {
            transport: "mcp-stdio",
            agent: "bob",
            action: "screenshot",
            target: "s-2",
            ok: true,
            error: None,
            duration_ms: 12,
        })
        .await;
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .trim()
            .split('\n')
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert_eq!(lines[0]["agent"], "alice");
        assert_eq!(lines[0]["ok"], false);
        assert_eq!(lines[0]["error"], "session not found");
        assert_eq!(lines[0]["transport"], "rest");
        assert_eq!(lines[1]["ok"], true);
        assert!(lines[1]["error"].is_null());
        assert!(lines[0]["ts"].as_u64().unwrap() > 1_600_000_000_000);
    }
}

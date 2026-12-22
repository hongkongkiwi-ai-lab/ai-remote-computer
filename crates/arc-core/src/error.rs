//! Error type shared across crates.

use std::sync::Arc;

/// Convenience alias used throughout the workspace.
pub type Result<T> = std::result::Result<T, Error>;

/// Every failure surfaced by a backend or by the session manager.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("device not found: {0}")]
    DeviceNotFound(String),
    #[error("session not found: {0}")]
    SessionNotFound(String),
    #[error("session is not connected (state: {0})")]
    NotConnected(String),
    #[error("access denied for agent {agent}: {reason}")]
    AccessDenied { agent: String, reason: String },
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported by the {0} backend: {1}")]
    Unsupported(&'static str, String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("connection closed: {0}")]
    ConnectionClosed(String),
    #[error("timed out waiting for {0}")]
    Timeout(String),
    #[error("too many open sessions (limit {0})")]
    TooManySessions(usize),
    #[error("connect failed (session {session}): {reason}")]
    ConnectFailed { session: String, reason: String },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("{0}")]
    Backend(String),
    #[error("io error: {0}")]
    Io(#[from] Arc<std::io::Error>),
}

impl Error {
    /// Whether reconnecting the same endpoint can plausibly succeed.
    pub fn is_retryable(&self) -> bool {
        !matches!(
            self,
            Error::AuthFailed(_)
                | Error::InvalidArgument(_)
                | Error::AccessDenied { .. }
                | Error::Unsupported(..)
                | Error::DeviceNotFound(_)
                | Error::TooManySessions(_)
                | Error::ConnectFailed { .. }
        )
    }

    /// Maps a transport failure to the error a caller should see.
    pub fn from_io(err: std::io::Error) -> Self {
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted => Error::ConnectionClosed(err.to_string()),
            ErrorKind::TimedOut => Error::Timeout(err.to_string()),
            _ => Error::Io(Arc::new(err)),
        }
    }

    /// `true` when this error means the peer went away rather than the request was wrong.
    pub fn is_disconnect(&self) -> bool {
        matches!(self, Error::ConnectionClosed(_) | Error::Timeout(_))
    }
}

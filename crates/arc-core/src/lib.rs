//! Protocol-agnostic core shared by every backend and by the MCP/REST server.
//!
//! A [`SessionBackend`] owns one remote display connection. It publishes decoded
//! RGBA [`Frame`]s and accepts low-level [`InputEvent`]s. The [`SessionManager`]
//! supervises backends (connect timeouts, reconnects, release-on-close) and turns
//! high-level [`Command`]s into backend events.

pub mod backend;
pub mod coords;
pub mod error;
pub mod frame;
pub mod image;
pub mod input;
pub mod protocol;
pub mod proxy;
pub mod secret;
pub mod session;

pub use backend::{
    BackendCapabilities, BackendFactory, BackendRegistry, ClipboardOp, DisplayInfo, DomNode,
    Endpoint, SessionBackend,
};
pub use error::{Error, Result};
pub use frame::Frame;
pub use input::{
    Action, ButtonState, Command, CoordSpace, InputEvent, InputOptions, Key, PointerButton,
    PressedState,
};
pub use protocol::Protocol;
pub use secret::{SecretString, redact_secrets};
pub use session::{
    Capture, CapturedImage, ChangedRegion, FrameInfo, GridSpec, ImageFormat, ImageMap,
    InputOutcome, ScreenshotOptions, SessionHandle, SessionManager, SessionState, SessionSummary,
    StepRecord,
};

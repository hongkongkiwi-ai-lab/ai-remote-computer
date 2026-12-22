//! Front end shared by the MCP and REST transports: the app state, bearer-token
//! authentication for HTTP, the MCP tool handlers and the REST router.
//!
//! Every request is attributed to an [`Agent`]. stdio sessions get their agent
//! from the command line; HTTP requests from their bearer token. The policy in
//! `arc-policy` decides which devices and capabilities each agent may use.

mod app;
mod auth;
mod mcp;
mod rest;

pub use app::{Agent, App};
pub use auth::{TokenEntry, Tokens};
pub use mcp::ArcMcp;
pub use rest::router;

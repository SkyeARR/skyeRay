//! The operator API in front of status, risk, and proposed changes. Privileged routes require the operator grant.
//!
//! Posture: Operator API. Privileged routes require the operator grant. skye does not serve this API. An invoke body is not the model-text gate and is not a send authority.
#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod api_adapter;
pub mod skye_bot;
pub mod skyear_api;
pub mod ticket_desk;

pub use skyear_api::NAME;
pub use skyear_api::VERSION;
pub use skyear_api::ApiPolicy;
pub use skyear_api::Method;
pub use skyear_api::Request;
pub use skyear_api::Value;
pub use skyear_api::Response;
pub use skyear_api::ApiError;
pub use skyear_api::ApiModule;
pub use skyear_api::Journal;
pub use skyear_api::JournalEvent;
pub use skyear_api::ApiStatus;

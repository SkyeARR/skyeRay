//! Model adapter. Desk roles emit artifacts. The live provider is [`provider::GrokProvider`].
//!
//! Posture: Model output stays untrusted. A reply cannot arm a ticket or sign.
//! desk emits artifacts. mind_adapter is not called by skye.
#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod desk;
pub mod mind_adapter;
pub mod provider;

pub use desk::Artifact;
pub use desk::Desk;
pub use desk::DeskError;
pub use desk::DeskEvent;
pub use desk::OperatingRole;
pub use desk::Source;
pub use desk::Vintage;
pub use mind_adapter::MindRole;
pub use mind_adapter::ModelReply;
pub use mind_adapter::AdapterError;
pub use mind_adapter::UniversalMindRouter;
pub use mind_adapter::EvidenceJournal;
pub use mind_adapter::StructuredDecoder;
pub use mind_adapter::AdapterConfig;
pub use mind_adapter::Assessment;
pub use provider::GrokProvider;

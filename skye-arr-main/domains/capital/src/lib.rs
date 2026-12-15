//! Positions, evaluations, and nonces held by the desk. Mutations are journaled and fail closed on overflow or capacity.
//!
//! Posture: Journaled positions and nonces. Overflow fails closed. The no-argument `skye` process does not load this tracker. [`LiveCapital`] is the opt-in runner `bins/skye` calls for `--dry-run` and `--live`. Desk roles still refuse live capital in `desk.rs` and do not call this crate.
#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod live_capital;
pub mod runtime_state;
pub mod portfolio_state_tracker;
pub mod treasury;

pub use domain_foundation::ADR_0010_SIGNED;
pub use domain_foundation::TESTNET_CYCLE_RECORDED;

pub use live_capital::BroadcastRecord;
pub use live_capital::ExecutionMode;
pub use live_capital::LiveCapital;
pub use live_capital::execution_mode;
pub use runtime_state::StatePolicy;
pub use runtime_state::Phase;
pub use runtime_state::StateError;
pub use runtime_state::Position;
pub use runtime_state::ClosedTrade;
pub use runtime_state::PendingEvaluation;
pub use runtime_state::PendingNonce;
pub use runtime_state::HistoryEntry;
pub use runtime_state::StoredRuntimeState;
pub use runtime_state::StateStore;
pub use runtime_state::StateSnapshot;
pub use runtime_state::RuntimeStatus;
pub use runtime_state::RuntimeState;
pub use portfolio_state_tracker::PPM_SCALE;
pub use portfolio_state_tracker::PortfolioPolicy;
pub use portfolio_state_tracker::PortfolioError;
pub use portfolio_state_tracker::ScannedAccount;
pub use portfolio_state_tracker::PortfolioScanner;
pub use portfolio_state_tracker::PriceQuote;
pub use portfolio_state_tracker::PriceSource;
pub use portfolio_state_tracker::AccountChange;
pub use portfolio_state_tracker::PriceChange;
pub use portfolio_state_tracker::AccountSubscription;
pub use portfolio_state_tracker::SwingAssessment;
pub use portfolio_state_tracker::VolatilityAnalyzer;
pub use portfolio_state_tracker::Holding;
pub use portfolio_state_tracker::PortfolioEvent;
pub use portfolio_state_tracker::PortfolioEventSink;
pub use portfolio_state_tracker::StoredPortfolioState;
pub use portfolio_state_tracker::PortfolioStore;
pub use portfolio_state_tracker::PortfolioStats;
pub use portfolio_state_tracker::PortfolioStatus;
pub use portfolio_state_tracker::PortfolioStateTracker;

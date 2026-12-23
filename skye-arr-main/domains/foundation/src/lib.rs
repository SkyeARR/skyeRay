//! Shared identity, buffers, and numeric helpers. This crate does not open a socket or sign a transaction.
//!
//! Posture: No socket and no signature. lineage uses WelfordAccumulator and StateSpaceWorker from this crate. skyebase and the ring buffer are not called by skye.
#![forbid(unsafe_code)]
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod skyebase;
pub mod ring_buffer;
pub mod welford_accumulator;
pub mod state_space_worker;

pub use skyebase::SCHEMA_VERSION;
pub use skyebase::ConfigValue;
pub use skyebase::BaseLimits;
pub use skyebase::BaseError;
pub use skyebase::Port;
pub use skyebase::ConfigSource;
pub use skyebase::WiringStatus;
pub use skyebase::SkyeStatus;
pub use skyebase::SkyeBase;
pub use skyebase::AdaptiveResult;
pub use skyebase::AdaptiveAssessment;
pub use skyebase::resolve_config;
pub use ring_buffer::next_power_of_two;
pub use ring_buffer::RingBuffer;
pub use ring_buffer::BooleanRingBuffer;
pub use ring_buffer::IntRingBuffer;
pub use ring_buffer::MetricBuffers;
pub use ring_buffer::create_metric_buffers;

/// True because `docs/work/testnet-observation.toml` records a Sepolia spend,
/// a signet spend included in block 335607, and a finalized devnet spend.
/// This constant is not a hybrid seal. It records the testnet cycle.
/// The live pathway default is mainnet, in `policy/desk-vault.sops.yaml`.
pub const ADR_0010_SIGNED: bool = true;

/// True for the same observation. The signet leg had one confirmation when the
/// block was observed, so this flag does not claim 6 Bitcoin confirmations.
pub const TESTNET_CYCLE_RECORDED: bool = true;
pub use ring_buffer::RingBufferStatus;
pub use welford_accumulator::WelfordSnapshot;
pub use welford_accumulator::WelfordErrorKind;
pub use welford_accumulator::WelfordError;
pub use welford_accumulator::WelfordAccumulator;
pub use state_space_worker::WorkerPolicy;
pub use state_space_worker::WorkerStatus;
pub use state_space_worker::StateReadiness;
pub use state_space_worker::WorkerError;
pub use state_space_worker::Matrix;
pub use state_space_worker::Model;
pub use state_space_worker::FilterState;
pub use state_space_worker::TickInput;
pub use state_space_worker::TickOutput;
pub use state_space_worker::WorkerTelemetry;
pub use state_space_worker::WorkerSnapshot;
pub use state_space_worker::StateSpaceWorker;

/// Whole USDC tokens to atomic units. USDC has 6 decimals.
///
/// This is the only prepare function. `adapter_sdk::prepare_usdc` calls it.
/// Zero is not an amount. Overflow is not an amount.
pub const fn prepare_usdc(whole: u64) -> Option<u128> {
    if whole == 0 {
        return None;
    }
    (whole as u128).checked_mul(1_000_000)
}

#[cfg(test)]
mod prepare_usdc_tests {
    use super::prepare_usdc;

    #[test]
    fn one_thousand_usdc_is_one_billion_atomic_and_zero_is_not() {
        assert_eq!(prepare_usdc(1_000), Some(1_000_000_000));
        assert_eq!(prepare_usdc(1), Some(1_000_000));
        assert_eq!(prepare_usdc(0), None);
    }
}

//! Public-data gather for the live path.
//!
//! The live readers in `bins/skye` (`quote`, `tape`) and `bins/cross-arb` dial
//! with `curl` and did not page or share a budget. This crate is what they call
//! before that dial. The price lines are Coinbase, Binance's market-data host,
//! CoinGecko, and Kraken public REST. The RPC lines are the hosts the desk
//! already dials, and only read methods. It does not add an HTTP stack: ADR
//! 0001 keeps the hand-rolled client and `curl` on the desk. It does not send
//! an order and it does not broadcast.
//!
//! Pacing is `tokio-rate-limit` (sync, per host) and `async-throttle-rs` (async
//! page loop). Quotes are `market-maker-rs`. Every FIX 4.4 message type is the
//! `fix44` dictionary. Historical books are appended locally, with no row cap
//! from a third-party archive.
//!
//! Posture: Observe and pace. No chain send. No order entry. FIX execution
//! message types are refused even though `fix44` generates all 93 of them.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod archive;
mod fixgate;
mod lines;
mod maker;
mod pace;
mod rpc;
mod venues;

pub use archive::{BookArchive, BookRow, record_top};
pub use fixgate::{admit_fix, encode_heartbeat, fix44_msg_types};
pub use lines::{
    Asset, Chain, Fire, Shot, agree, btc_shots, desk_assets, parse_shot, rpc_balance, rpc_shots,
    ticker_shots, wallet_assets,
};
pub use maker::{cross_chain_edge_bps, inventory_quotes};
pub use pace::{Permit, admit, host_key};
pub use rpc::{rpc_read_body, rpc_submit_body};
pub use venues::{
    Book, PagePace, PublicTrade, Venue, page_trades, page_trades_paced, parse_trades_page,
    public_get, trades_url,
};

/// One row of the crate audit. `linked` is a Cargo dependency of this crate.
#[derive(Clone, Copy, Debug)]
pub struct CrateDecision {
    /// crates.io name. `chainrpc` is not a published crate.
    pub name: &'static str,
    /// Version looked up when this table was written. `—` means unpublished.
    pub version: &'static str,
    /// Present in this crate's `Cargo.toml`.
    pub linked: bool,
    /// The crate itself walks a historical cursor.
    pub pages: bool,
    /// The crate itself waits or denies on a budget.
    pub paces: bool,
    /// Why it is linked, or why the desk does not depend on it.
    pub reason: &'static str,
}

/// `nautilus-kraken` pages, and it is not linked. The desk does not read Kraken.
pub const CRATE_AUDIT: &[CrateDecision] = &[
    CrateDecision {
        name: "async-throttle-rs",
        version: "0.1.1",
        linked: true,
        pages: false,
        paces: true,
        reason: "MIT. Tokio token bucket. Used by the async trade page loop. Does not page.",
    },
    CrateDecision {
        name: "tokio-rate-limit",
        version: "0.12.0",
        linked: true,
        pages: false,
        paces: true,
        reason: "MIT OR Apache-2.0. Lock-free GCRA token bucket, default features off so axum stays out. Used by admit(). Does not page.",
    },
    CrateDecision {
        name: "nautilus-kraken",
        version: "0.70.0",
        linked: false,
        pages: true,
        paces: false,
        reason: "Real, and it pages one venue this desk does not use. LGPL-3.0-only is not in deny.toml. Not linked.",
    },
    CrateDecision {
        name: "nautilus_trader",
        version: "0.70.0",
        linked: false,
        pages: false,
        paces: false,
        reason: "Real container crate. Same LGPL-3.0-only refusal as nautilus-kraken.",
    },
    CrateDecision {
        name: "nautilus-trader",
        version: "0.70.0",
        linked: false,
        pages: false,
        paces: false,
        reason: "Same crate as nautilus_trader under a hyphenated name. Not linked.",
    },
    CrateDecision {
        name: "market-maker-rs",
        version: "0.10.0",
        linked: true,
        pages: false,
        paces: false,
        reason: "MIT. Avellaneda-Stoikov quotes. Default features are empty, so the optional hyper server is not built.",
    },
    CrateDecision {
        name: "fix44",
        version: "0.1.0",
        linked: true,
        pages: false,
        paces: false,
        reason: "MIT OR Apache-2.0. Generates every FIX 4.4 message from the vendored QuickFIX dictionary. Order entry stays refused.",
    },
    CrateDecision {
        name: "oxarchive",
        version: "1.23.0",
        linked: false,
        pages: true,
        paces: true,
        reason: "MIT, and it pages, but the free tier caps connections and replay. That is the limit this archive exists to leave behind. Also a new HTTP client, which ADR 0001 refuses.",
    },
    CrateDecision {
        name: "rustrade-data",
        version: "0.25.0",
        linked: false,
        pages: false,
        paces: false,
        reason: "MIT. Live sockets and a second market-data stack. ADR 0001 refuses a new HTTP client. Coinbase and Binance paging is the custom SDK in this crate.",
    },
    CrateDecision {
        name: "digdigdig3",
        version: "0.3.37",
        linked: false,
        pages: false,
        paces: false,
        reason: "MIT OR Apache-2.0. Forty-seven connectors and a new WebSocket stack. ADR 0001 refuses that trust root.",
    },
    CrateDecision {
        name: "oanda-rs",
        version: "0.2.2",
        linked: false,
        pages: false,
        paces: true,
        reason: "BSD-3-Clause. A rate-limit example that pulls reqwest. The shape (budget before the call, retry after a deny) is what admit() does. The crate is not linked.",
    },
    CrateDecision {
        name: "kraken-async-rs",
        version: "0.16.0",
        linked: false,
        pages: true,
        paces: true,
        reason: "MIT community client. Not linked: it depends on hyper-tls and native-tls, which ADR 0001 refuses. Public REST is the Kraken fire line in this crate.",
    },
    CrateDecision {
        name: "chainrpc",
        version: "—",
        linked: false,
        pages: false,
        paces: false,
        reason: "Not a crates.io crate. Read-only JSON-RPC bodies live in this crate. Sends are not built.",
    },
];

/// Failures of pacing, parsing, or a refused send.
#[derive(Debug, thiserror::Error)]
pub enum GatherError {
    /// The host budget or the wait was exhausted.
    #[error("rate limited")]
    RateLimited,
    /// Too many gathers are already in flight.
    #[error("connection cap")]
    ConnectionCap,
    /// The URL is not an http(s) URL this pacer will admit.
    #[error("refused host")]
    Host,
    /// The pair is not one of the four public books.
    #[error("refused pair")]
    Pair,
    /// A venue page could not be read.
    #[error("venue page: {0}")]
    Page(String),
    /// FIX order entry is not sent from this crate.
    #[error("execution message {0} is not sent from the gather path")]
    ExecutionRefused(String),
    /// `MsgType` is not in the FIX 4.4 dictionary.
    #[error("unknown FIX msg type {0}")]
    UnknownFix(String),
    /// The method is not a read on the allowlist.
    #[error("rpc method refused")]
    RpcRefused,
    /// The local archive could not be written or read.
    #[error("archive: {0}")]
    Archive(String),
    /// The linked market-maker returned no quote.
    #[error("quote: {0}")]
    Quote(String),
    /// A local read or write failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

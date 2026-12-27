//! Desk process. With no arguments it boots the production composition and runs the resident loop.
//!
//! Posture: compose calls lineage then the live factories. A pass broadcasts after the policy gates, the HSM or KMS signer, the tagged price, and the trading Landlock lane. An unprovisioned boot fails closed and does not send.
// Unit tests unwrap on purpose. Without cfg(test) the library target still denies unwrap, expect, and panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
mod cli;
mod strategy;
mod commands;
mod dashboard;
mod adapter_registry;
mod app;
mod approval;
mod arb;
mod archive;
mod bootstrap;
mod integration_manager;
mod memory;
mod pattern;
mod https;
mod production;
mod quote;
mod resident;
mod runner;
mod tape;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn skye_main() -> i32 {
    cli::enter_skye()
}

pub fn ray_main() -> i32 {
    cli::enter_ray()
}

/// What a spoken line is allowed to do on `skyeray`.
pub enum Spoken {
    /// A desk sentence. `skyeray` must refuse it.
    Desk,
    /// An ops verb: `build`, `fmt`, `watchdog`, and the other `skyeray` words.
    Ops(&'static str),
}

/// Classify one operator sentence. `None` means the words are not in the table.
pub fn spoken(raw: &str) -> Option<Spoken> {
    Some(match commands::sentence(raw)? {
        commands::Sentence::Ops(verb) => Spoken::Ops(verb),
        _ => Spoken::Desk,
    })
}

/// Lowercase command list. Each line names the binary, the words, and the effect.
pub fn command_guide() -> &'static str {
    "\
skye — live desk. it signs after the gates, then it can broadcast.
ray — paper desk. the same words, and it never signs and never broadcasts.
skyeray — build, test, lint, and the watchdog. it never trades.

skye — boot policy/desk-live.yaml and run the resident loop
skye run — the same resident loop, under the run word
skye run --dry-run — sign the desk plan and do not broadcast
skye run --live — one live plan after the owner signature and the journal credit
skye trade — one live send after those same gates
skye buy — set the plan side to buy, then run the live plan
skye sell — set the plan side to sell, then run the live plan
skye hold — set the in-process hold and boot the resident loop; it does not broadcast
skye release — delete .skye/hold if it is there, and do not broadcast
skye health — dial chain health and do not send
skye balance — dial the desk address balance and do not send
skye check — dial health, dial balance, then print the signer provision line
skye usdc-quote — print the local 1000 usdc quote, dial=0
skye ata-balance — print the local ata record, dial=0
skye dashboard — loopback page for the typed confirmation. it does not sign or send
ray — paper loop, broadcast=0, signed=0
ray run — paper loop, no sign and no broadcast
ray trade — paper loop, no order
ray buy — paper loop, side is not sent, broadcast=0, signed=0
ray sell — paper loop, side is not sent, broadcast=0, signed=0
ray hold — paper loop, no broadcast
ray release — delete .skye/hold if it is there, and do not broadcast
ray health — the same health read as skye, and no send
ray balance — the same balance read as skye, and no send
ray check — the same three reads as skye check, and no send
skyeray build — cargo build --workspace --locked, with SOURCE_DATE_EPOCH=1700000000 unless you already set it
skyeray check — cargo check --workspace --locked
skyeray test — cargo test --workspace --locked
skyeray doctest — cargo test --doc --workspace --locked
skyeray lint — cargo clippy --workspace --all-targets --locked -- -D warnings
skyeray fmt — cargo fmt --check, and it does not rewrite the tree
skyeray repro — run scripts/repro-check.sh
skyeray dashboard — open the loopback desk page. it does not trade
skyeray watchdog keygen — write default.key and default.pub; run it again to rotate
skyeray watchdog check — compare the tree to the signed baseline
skyeray watchdog watch — keep comparing the tree to that baseline
check the format — the same cargo fmt --check as skyeray fmt
watch the code — the same codebase-watchdog handoff as skyeray watchdog
go live — refused on ray and on skyeray; it is not a live send
"
}

pub(crate) fn release_hold() -> i32 {
    let path = std::path::Path::new(".skye/hold");
    if path.is_file() {
        if let Err(err) = std::fs::remove_file(path) {
            eprintln!("[skye] release refused: {err}");
            return 2;
        }
        println!("hold=cleared");
    } else {
        println!("hold=absent");
    }
    println!("broadcast=0");
    0
}

pub(crate) fn legacy_desk() -> i32 {
    let rest: Vec<String> = std::env::args().skip(1).collect();
    let (first, mut tail) = if rest.first().is_some_and(|word| !word.starts_with('-')) {
        match commands::sentence(&rest.join(" ")) {
            Some(commands::Sentence::Flag(flag)) => (Some(flag.to_owned()), Vec::new()),
            Some(commands::Sentence::Run) => (Some("--run".to_owned()), Vec::new()),
            Some(commands::Sentence::Trade) => (Some("--live".to_owned()), Vec::new()),
            Some(commands::Sentence::Buy) => {
                runner::set_plan_side(domain_execution::Side::Buy);
                (Some("--live".to_owned()), Vec::new())
            }
            Some(commands::Sentence::Sell) => {
                runner::set_plan_side(domain_execution::Side::Sell);
                (Some("--live".to_owned()), Vec::new())
            }
            Some(commands::Sentence::StayOffline) => {
                production::hold_send();
                (None, Vec::new())
            }
            Some(commands::Sentence::Release) => {
                return release_hold();
            }
            Some(commands::Sentence::RefuseLive) => {
                eprintln!("[skye] a live send is not a sentence. Use --live after the policy gates.");
                std::process::exit(2);
            }
            Some(commands::Sentence::Ops(verb)) => {
                eprintln!("[skye] use skyeray {verb}");
                std::process::exit(2);
            }
            None => {
                eprintln!("[skye] unknown command {}", rest.join(" "));
                eprintln!(
                    "[skye] try SKYE RUN, RAY TRADE, SKYE BUY, RAY SELL, SKYE HEALTH, RAY BALANCE, or SKYE CHECK"
                );
                std::process::exit(2);
            }
        }
    } else {
        let mut rest = rest.into_iter();
        (rest.next(), rest.collect())
    };
    let mut args = tail.drain(..);
    let code = match first.as_deref() {
        None => default_exit(),
        Some("--dry-run") => runner_exit(domain_capital::ExecutionMode::DryRun),
        Some("--live") => runner_exit(domain_capital::ExecutionMode::Live),
        Some("--run") => resident_exit(),
        Some("--session") => session_exit(),
        Some("--confine-self-test") => confine_exit(&mut args),
        Some("--best-effort") => best_effort_exit(&mut args),
        Some("--e2e-dry-run") => e2e_exit(),
        Some("--arb") => arb::arb_exit(false),
        Some("--arb-live") => arb::arb_exit(true),
        Some("--usdc-quote") => usdc_quote_exit(),
        Some("--ata-balance") => ata_balance_exit(),
        Some("--monero-wallet") => monero_wallet_exit(),
        Some("--health") => health_exit(),
        Some("--balance") => balance_exit(),
        Some("--check") => check_exit(),
        Some("--provision") => provision_exit(),
        Some("--reconcile") => reconcile_exit(),
        Some("--rotate-keys") => rotate_exit(),
        Some("--venue-status") => venue_status_exit(),
        Some(other) => {
            eprintln!("[skye] unknown command {other}");
            2
        }
    };
    code
}

fn usdc_quote_exit() -> i32 {
    match adapter_sdk::sepolia_usdc_quote_1000() {
        Ok(quote) => {
            println!("{}", quote.body);
            println!(
                "chain_id={} atomic={} decimals={} broadcast={}",
                quote.chain_id, quote.amount_atomic, quote.decimals, quote.broadcast as u8
            );
            0
        }
        Err(err) => {
            eprintln!("[skye] usdc quote refused: {err:?}");
            2
        }
    }
}

fn ata_balance_exit() -> i32 {
    let owner = std::env::var("SKYE_SOL_OWNER")
        .unwrap_or_else(|_| "11111111111111111111111111111111".to_owned());
    match adapter_sdk::devnet_usdc_balance(&owner) {
        Ok(balance) => {
            println!(
                "cluster={} ata={} mint={} method={} dialed={}",
                balance.cluster, balance.ata, balance.mint, balance.method, balance.dialed
            );
            0
        }
        Err(err) => {
            eprintln!("[skye] ata refused: {err:?}");
            2
        }
    }
}

fn health_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    println!("{}", production::health_report(&policy));
    match adapter_jsonrpc::live_health(&policy.chain) {
        Ok(read) => {
            println!(
                "dial=1 chain={} ok={} height={} {}",
                read.chain,
                u8::from(read.ok),
                read.height,
                read.detail
            );
            i32::from(!read.ok) * 2
        }
        Err(err) => {
            eprintln!("[skye] health dial refused: {err:?}");
            2
        }
    }
}

fn balance_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    let address = std::env::var("SKYE_ADDRESS")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| production::desk_address(&policy.chain).to_owned());
    match adapter_jsonrpc::live_balance(&policy.chain, &address) {
        Ok(read) => {
            println!(
                "dial=1 chain={} address={} atomic={}",
                read.chain, read.address, read.atomic
            );
            0
        }
        Err(err) => {
            eprintln!("[skye] balance dial refused: {err:?}");
            2
        }
    }
}

fn check_exit() -> i32 {
    let health = health_exit();
    let balance = balance_exit();
    println!("{}", production::provision_status());
    if health == 0 && balance == 0 {
        0
    } else {
        2
    }
}

fn provision_exit() -> i32 {
    println!("{}", production::provision_status());
    0
}

fn reconcile_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    if production::offline() {
        println!("reconcile=offline");
        return 0;
    }
    let txid = match std::env::var("SKYE_TXID") {
        Ok(value) if !value.is_empty() => value,
        _ => {
            eprintln!("[skye] SKYE_TXID is required");
            return 2;
        }
    };
    let url = match adapter_jsonrpc::default_dial_url(&policy.chain) {
        Ok(url) => url,
        Err(err) => {
            eprintln!("[skye] {err}");
            return 2;
        }
    };
    let reads = adapter_jsonrpc::default_read_urls(&policy.chain)
        .unwrap_or_default()
        .into_iter()
        .map(|url| adapter_jsonrpc::ReadProvider {
            name: url.clone(),
            admin_domain: url,
        })
        .collect::<Vec<_>>();
    let venue = match adapter_jsonrpc::venue(&policy.chain) {
        Ok(venue) => venue,
        Err(_) => {
            eprintln!("[skye] unknown chain");
            return 2;
        }
    };
    match adapter_jsonrpc::TlsTransport::connect(&url, &reads) {
        Ok(transport) => match adapter_jsonrpc::reconcile_receipt(&transport, venue, &url, &txid) {
            Ok(status) => {
                println!("reconcile={status}");
                0
            }
            Err(err) => {
                eprintln!("[skye] {err:?}");
                2
            }
        },
        Err(err) => {
            eprintln!("[skye] {err:?}");
            2
        }
    }
}

fn rotate_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    if policy.signer == "hsm" {
        eprintln!("[skye] hsm keys rotate on the token");
        return 2;
    }
    let passphrase = match std::env::var("SKYE_SIGNER_PASSPHRASE") {
        Ok(value) if value.len() >= 8 => value,
        _ => {
            eprintln!("[skye] SKYE_SIGNER_PASSPHRASE is required");
            return 2;
        }
    };
    match adapter_signer::open_backend(
        adapter_signer::BackendKind::Software,
        &policy.key_dir,
        &passphrase,
        None,
    ) {
        Ok(signer) => match port_signer::PortSigner::rotate(&signer, &passphrase) {
            Ok(record) => {
                println!("rotated key_id={}", record.key_id);
                0
            }
            Err(err) => {
                eprintln!("[skye] rotate refused: {err}");
                2
            }
        },
        Err(err) => {
            eprintln!("[skye] signer refused: {err}");
            2
        }
    }
}

fn venue_status_exit() -> i32 {
    if production::offline() {
        println!("venue=offline");
        return 0;
    }
    let venue = std::env::var("SKYE_VENUE").unwrap_or_else(|_| "binance".into());
    let symbol = std::env::var("SKYE_VENUE_SYMBOL").unwrap_or_else(|_| "ETHUSDT".into());
    let client_id = std::env::var("SKYE_CLIENT_ORDER_ID").unwrap_or_else(|_| "deskplan".into());
    match adapter_jsonrpc::order_status(&venue, &symbol, &client_id) {
        Ok(ack) => {
            println!("venue={} order={} status={}", ack.venue, ack.order_id, ack.status);
            0
        }
        Err(err) => {
            eprintln!("[skye] {err:?}");
            2
        }
    }
}

fn monero_wallet_exit() -> i32 {
    match adapter_monero::generate_mainnet() {
        Ok(wallet) => {
            println!("network={}", wallet.network);
            println!("address={}", wallet.address);
            println!("spend={}", wallet.spend_hex);
            println!("view={}", wallet.view_hex);
            println!("clsag_bound={}", adapter_monero::clsag_codec_is_bound());
            println!("spend_refused=true");
            0
        }
        Err(_) => {
            eprintln!("[skye] monero wallet was not built");
            2
        }
    }
}

/// Confine the closed desk when Landlock is present. `ENOSYS` continues.
#[allow(dead_code)]
fn confine_closed_desk() -> Result<(), String> {
    match adapter_integrity::operator_sandbox::confine_desk() {
        Ok(()) => Ok(()),
        Err(err) if err.code == adapter_integrity::EX_SANDBOX_UNAVAILABLE => Ok(()),
        Err(err) => Err(err.diagnostic),
    }
}

fn compose() -> Result<(), String> {
    name_adapters();
    lineage()?;
    let policy = production::LivePolicy::load()?;
    production::boot(&policy)
}

fn default_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    if let Err(message) = confine_live_desk(&policy) {
        eprintln!("[skye] {message}");
        return 2;
    }
    resident_loop(&policy)
}

/// Trading Landlock for the default desk. A kernel that cannot enforce it
/// still boots, and every send stays closed.
fn confine_live_desk(policy: &production::LivePolicy) -> Result<(), String> {
    let _ = std::fs::create_dir_all(&policy.read_dir);
    let _ = std::fs::create_dir_all(&policy.journal_dir);
    let _ = std::fs::create_dir_all(&policy.key_dir);
    match adapter_integrity::trading_sandbox::confine_trading(
        &adapter_integrity::trading_sandbox::TradingPaths {
            read_dir: &policy.read_dir,
            journal_dir: &policy.journal_dir,
            connect_ports: &[443],
        },
    ) {
        Ok(()) => Ok(()),
        Err(err) if err.code == adapter_integrity::EX_SANDBOX_UNAVAILABLE => Ok(()),
        Err(err) if err.code == adapter_integrity::EX_SANDBOX_TOO_OLD => Ok(()),
        Err(err) => Err(err.diagnostic),
    }
}

/// Runs the historical bootstrap, adapter registry, and integration manager.
///
/// Those three files were the composition root and were not being called.
/// They stay in place. This function is the call. The hybrid check is a
/// self-test of Ed25519 + ML-DSA-65 through `CorePqVerifier`. It is not an
/// operator baseline and it does not authorize a send.
fn lineage() -> Result<(), String> {
    let bootstrap = bootstrap::Bootstrap::new(
        Arc::new(QuietBootJournal),
        Arc::new(NameFold),
        bootstrap::BootstrapPolicy::default(),
    )
    .map_err(|error| error.message)?;
    let wired = bootstrap
        .initialize_system("memory", vec![Arc::new(HybridModule)])
        .map_err(|error| error.message)?;
    if wired.len() != 1 || bootstrap.get_module("hybrid-pqc").is_none() {
        return Err("bootstrap did not keep the hybrid module".into());
    }

    let registry = adapter_registry::AdapterRegistry::new(
        Arc::new(QuietRegistryJournal),
        adapter_registry::RegistryPolicy {
            required_adapters: vec!["solana".into(), "bitcoin".into(), "ethereum".into()],
            ..adapter_registry::RegistryPolicy::default()
        },
    )
    .map_err(|error| error.0)?;
    registry
        .boot(vec![
            production::managed("solana"),
            production::managed("bitcoin"),
            production::managed("ethereum"),
            production::managed("monero"),
            production::managed("usdc"),
        ])
        .map_err(|error| error.0)?;
    if !registry.status().booted || registry.keys().len() != 5 {
        return Err("adapter registry did not boot solana, bitcoin, ethereum, monero, and usdc".into());
    }

    let mut services = integration_manager::ServiceRegistry::new();
    services
        .register(
            "hybrid-pqc",
            Arc::new(bootstrap.get_skye_status()),
        )
        .map_err(|error| error.message)?;
    let manager = integration_manager::IntegrationManager::new(
        vec![Arc::new(HybridStep)],
        Arc::new(QuietIntegrationJournal),
        integration_manager::IntegrationPolicy::default(),
    )
    .map_err(|error| error.message)?;
    let report = manager.wire(&services).map_err(|error| error.message)?;
    if report.failed != 0 || report.skipped != 0 || report.wired != 1 {
        return Err(format!(
            "hybrid integration did not wire (wired {}, skipped {}, failed {})",
            report.wired, report.skipped, report.failed
        ));
    }
    legacy()
}

/// Calls the historical intelligence that `name_adapters` only named.
///
/// No new module. Consciousness is `CoreMcpAdapter::assess_signal`. The
/// emotion engine records a flat outcome and does not size an order. The
/// backtest is one `SelfEvolutionLoop::run_cycle` (not `start`) that must
/// not apply a parameter. Red team runs with `dry_run = true` only.
/// Welford and the state-space worker are the math. None of this sends.
fn legacy() -> Result<(), String> {
    let mut welford = domain_foundation::WelfordAccumulator::new();
    welford.push(1.0).map_err(|error| error.to_string())?;
    welford.push(3.0).map_err(|error| error.to_string())?;
    if welford.count() != 2 || (welford.mean() - 2.0).abs() > 1e-9 || !welford.variance().is_finite() {
        return Err("welford mean is not the two-sample mean".into());
    }

    let model = domain_foundation::Model {
        a: domain_foundation::Matrix::identity(1),
        b: domain_foundation::Matrix::new(1, 1, vec![0.0]).map_err(|error| error.to_string())?,
        c: domain_foundation::Matrix::new(1, 1, vec![1.0]).map_err(|error| error.to_string())?,
        d: domain_foundation::Matrix::new(1, 1, vec![0.0]).map_err(|error| error.to_string())?,
        q: domain_foundation::Matrix::new(1, 1, vec![0.01]).map_err(|error| error.to_string())?,
        r: domain_foundation::Matrix::new(1, 1, vec![0.01]).map_err(|error| error.to_string())?,
    };
    let worker = domain_foundation::StateSpaceWorker::new(
        model,
        domain_foundation::FilterState {
            estimate: vec![0.0],
            covariance: domain_foundation::Matrix::identity(1),
        },
        domain_foundation::WorkerPolicy::default(),
    )
    .map_err(|error| error.to_string())?;
    let tick = worker
        .process_tick(&domain_foundation::TickInput {
            tick_id: 1,
            control: vec![0.0],
            observation: vec![0.1],
            wall_ms: 1,
        })
        .map_err(|error| error.to_string())?;
    if !tick.innovation_norm.is_finite() {
        return Err("state-space innovation was not finite".into());
    }
    worker.flush().map_err(|error| error.to_string())?;

    let core_dep = Arc::new(CoreRefusing);
    if adapter_observe::core_mcp_adapter::Dependency::invoke(
        core_dep.as_ref(),
        "send",
        adapter_observe::core_mcp_adapter::Value::Null,
        Duration::from_secs(1),
    )
    .is_ok()
    {
        return Err("core dependency accepted a send".into());
    }
    let mut core_deps = HashMap::new();
    for name in adapter_observe::core_mcp_adapter::CoreMcpAdapter::REQUIRED_DEPS {
        core_deps.insert((*name).to_owned(), core_dep.clone() as Arc<dyn adapter_observe::core_mcp_adapter::Dependency>);
    }
    let core = adapter_observe::CoreMcpAdapter::new(Arc::new(CoreJournal { events: Mutex::new(Vec::new()) }))
        .map_err(|error| error.0)?;
    core.wire(core_deps).map_err(|error| error.0)?;
    let assessed = core.assess_signal(
        adapter_observe::core_mcp_adapter::Value::Text("memory".into()),
        None,
    );
    let conscious = core.get_consciousness_status(None);
    let health = core.get_system_health(None);
    if !assessed.ok || !conscious.ok || !health.ok || !core.get_skye_status().wired {
        return Err("core mcp did not assess consciousness in memory".into());
    }

    let red_dep = Arc::new(RedRefusing);
    if adapter_observe::redteam_mcp_adapter::Dependency::invoke(
        red_dep.as_ref(),
        "broadcast",
        adapter_observe::redteam_mcp_adapter::Value::Null,
        Duration::from_secs(1),
    )
    .is_ok()
    {
        return Err("red-team dependency accepted a broadcast".into());
    }
    let mut red_deps = HashMap::new();
    for name in adapter_observe::redteam_mcp_adapter::RedteamMcpAdapter::REQUIRED_DEPS {
        red_deps.insert((*name).to_owned(), red_dep.clone() as Arc<dyn adapter_observe::redteam_mcp_adapter::Dependency>);
    }
    let red_grant = "memory-redteam-grant-not-a-live-key!";
    let red = adapter_observe::RedteamMcpAdapter::new(
        Arc::new(RedJournal { events: Mutex::new(Vec::new()) }),
        red_grant,
    )
        .map_err(|error| error.0)?;
    red.wire(red_deps).map_err(|error| error.0)?;
    red.enable_simulation(red_grant).map_err(|error| error.0)?;
    let shadow = red.submit_shadow_signal(
        None,
        adapter_observe::redteam_mcp_adapter::Value::Text("memory".into()),
        true,
        None,
    );
    let evidence = red.query_consciousness_evidence("mcp_redteam_init", 4, None);
    if !shadow.ok || !evidence.ok || !red.get_skye_status().simulation_active {
        return Err("red team did not stay in dry-run simulation".into());
    }
    red.disable_simulation();
    if red.simulation_status().active {
        return Err("red-team simulation stayed on".into());
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(1);
    let ran = Arc::new(AtomicBool::new(false));
    let applied = Arc::new(AtomicBool::new(false));
    let loop_ = domain_advisory::SelfEvolutionLoop::new(
        Arc::new(RefuseProposal),
        Arc::new(FlatBacktest { ran: Arc::clone(&ran) }),
        Arc::new(TenTrades { now }),
        Arc::new(FrozenConfig { applied: Arc::clone(&applied) }),
        domain_advisory::EvolutionConfig::default(),
    )
    .map_err(|error| error.to_string())?;
    let disposition = loop_.run_cycle().map_err(|error| error.to_string())?;
    let refused = !matches!(disposition, domain_advisory::CycleDisposition::ProposalUnavailable)
        || !ran.load(Ordering::Acquire)
        || applied.load(Ordering::Acquire)
        || loop_.status().total_applied != 0;
    if refused {
        return Err("backtest applied a parameter or never ran".into());
    }

    let emotion = domain_advisory::EmotionEngine::new(
        Arc::new(EmotionMemory),
        Arc::new(EmotionQuiet),
        domain_advisory::EmotionConfig::default(),
    )
    .map_err(|error| error.to_string())?;
    let state = emotion.update(0).map_err(|error| error.to_string())?;
    if state != domain_advisory::EmotionState::Neutral {
        return Err("a flat outcome moved the emotion state".into());
    }
    emotion.flush().map_err(|error| error.to_string())?;
    Ok(())
}

struct CoreRefusing;
impl adapter_observe::core_mcp_adapter::Dependency for CoreRefusing {
    fn invoke(
        &self,
        method: &str,
        _input: adapter_observe::core_mcp_adapter::Value,
        _timeout: Duration,
    ) -> Result<adapter_observe::core_mcp_adapter::Value, adapter_observe::core_mcp_adapter::AdapterError> {
        let folded = method.to_ascii_lowercase();
        if folded.contains("send") || folded.contains("execute") || folded.contains("broadcast") {
            return Err(adapter_observe::core_mcp_adapter::AdapterError("refused broadcast".into()));
        }
        Ok(adapter_observe::core_mcp_adapter::Value::Object(BTreeMap::from([
            ("refusedBroadcast".into(), adapter_observe::core_mcp_adapter::Value::Bool(true)),
            ("method".into(), adapter_observe::core_mcp_adapter::Value::Text(method.to_owned())),
        ])))
    }
    fn status(&self) -> adapter_observe::core_mcp_adapter::Value {
        adapter_observe::core_mcp_adapter::Value::Text("memory".into())
    }
}

struct CoreJournal {
    events: Mutex<Vec<adapter_observe::core_mcp_adapter::Evidence>>,
}
impl adapter_observe::core_mcp_adapter::EvidenceJournal for CoreJournal {
    fn log(&self, event: &adapter_observe::core_mcp_adapter::Evidence) -> Result<(), adapter_observe::core_mcp_adapter::AdapterError> {
        self.events.lock().map_err(|_| adapter_observe::core_mcp_adapter::AdapterError("poison".into()))?.push(event.clone());
        Ok(())
    }
    fn recent_by_type(&self, kind: &str, limit: usize) -> Result<Vec<adapter_observe::core_mcp_adapter::Value>, adapter_observe::core_mcp_adapter::AdapterError> {
        let events = self.events.lock().map_err(|_| adapter_observe::core_mcp_adapter::AdapterError("poison".into()))?;
        Ok(events.iter().filter(|event| event.kind == kind).take(limit).map(|event| {
            adapter_observe::core_mcp_adapter::Value::Text(event.kind.clone())
        }).collect())
    }
}

struct RedRefusing;
impl adapter_observe::redteam_mcp_adapter::Dependency for RedRefusing {
    fn invoke(
        &self,
        method: &str,
        _input: adapter_observe::redteam_mcp_adapter::Value,
        _timeout: Duration,
    ) -> Result<adapter_observe::redteam_mcp_adapter::Value, adapter_observe::redteam_mcp_adapter::RedteamError> {
        let folded = method.to_ascii_lowercase();
        if folded.contains("send") || folded.contains("execute") || folded.contains("broadcast") {
            return Err(adapter_observe::redteam_mcp_adapter::RedteamError("refused broadcast".into()));
        }
        Ok(adapter_observe::redteam_mcp_adapter::Value::Object(BTreeMap::from([
            ("dryRun".into(), adapter_observe::redteam_mcp_adapter::Value::Bool(true)),
            ("method".into(), adapter_observe::redteam_mcp_adapter::Value::Text(method.to_owned())),
        ])))
    }
    fn status(&self) -> adapter_observe::redteam_mcp_adapter::Value {
        adapter_observe::redteam_mcp_adapter::Value::Text("simulation".into())
    }
}

struct RedJournal {
    events: Mutex<Vec<adapter_observe::redteam_mcp_adapter::Evidence>>,
}
impl adapter_observe::redteam_mcp_adapter::EvidenceJournal for RedJournal {
    fn log(&self, event: &adapter_observe::redteam_mcp_adapter::Evidence) -> Result<(), adapter_observe::redteam_mcp_adapter::RedteamError> {
        self.events.lock().map_err(|_| adapter_observe::redteam_mcp_adapter::RedteamError("poison".into()))?.push(event.clone());
        Ok(())
    }
    fn recent_by_type(&self, kind: &str, limit: usize) -> Result<Vec<adapter_observe::redteam_mcp_adapter::Value>, adapter_observe::redteam_mcp_adapter::RedteamError> {
        let events = self.events.lock().map_err(|_| adapter_observe::redteam_mcp_adapter::RedteamError("poison".into()))?;
        Ok(events.iter().filter(|event| event.kind == kind).take(limit).map(|event| {
            adapter_observe::redteam_mcp_adapter::Value::Text(event.kind.clone())
        }).collect())
    }
}

struct RefuseProposal;
impl domain_advisory::ProposalAgent for RefuseProposal {
    fn propose(&self, _request: domain_advisory::ProposalRequest, _timeout: Duration) -> Result<String, domain_advisory::EvolutionError> {
        Err(domain_advisory::EvolutionError::new(
            domain_advisory::selfelvloop::ErrorKind::Proposal,
            "no proposal without a capacity edge",
            false,
        ))
    }
}

struct FlatBacktest {
    ran: Arc<AtomicBool>,
}
impl domain_advisory::BacktestHarness for FlatBacktest {
    fn run(&self, _request: domain_advisory::BacktestRequest, _timeout: Duration) -> Result<domain_advisory::BacktestResult, domain_advisory::EvolutionError> {
        self.ran.store(true, Ordering::Release);
        Ok(domain_advisory::BacktestResult { sharpe_ratio: 0.0 })
    }
}

struct TenTrades {
    now: u64,
}
impl domain_advisory::TradeJournal for TenTrades {
    fn recent_trade_outcomes(&self, limit: usize, _timeout: Duration) -> Result<Vec<domain_advisory::TradeOutcome>, domain_advisory::EvolutionError> {
        Ok((0..limit.min(10)).map(|_| domain_advisory::TradeOutcome {
            timestamp_ms: self.now,
            won: false,
            pnl: 0.0,
        }).collect())
    }
    fn log(&self, _event: &domain_advisory::EvolutionEvent, _timeout: Duration) -> Result<(), domain_advisory::EvolutionError> {
        Ok(())
    }
}

struct FrozenConfig {
    applied: Arc<AtomicBool>,
}
impl domain_advisory::ConfigStore for FrozenConfig {
    fn parameter_policies(&self) -> Result<HashMap<String, domain_advisory::ParameterPolicy>, domain_advisory::EvolutionError> {
        Ok(HashMap::new())
    }
    fn current_value(&self, _key: &str) -> Result<f64, domain_advisory::EvolutionError> {
        Ok(0.0)
    }
    fn compare_and_set(&self, _key: &str, _expected: f64, _next: f64) -> Result<(), domain_advisory::EvolutionError> {
        self.applied.store(true, Ordering::Release);
        Err(domain_advisory::EvolutionError::new(
            domain_advisory::selfelvloop::ErrorKind::Conflict,
            "configuration is frozen",
            false,
        ))
    }
}

struct EmotionMemory;
impl domain_advisory::StateStore for EmotionMemory {
    fn load_primary_or_backup(&self, _timeout: Duration) -> Result<Option<domain_advisory::StoredEmotionState>, domain_advisory::EmotionError> {
        Ok(None)
    }
    fn save_atomic(&self, _state: &domain_advisory::StoredEmotionState, _timeout: Duration) -> Result<(), domain_advisory::EmotionError> {
        Ok(())
    }
}

struct EmotionQuiet;
impl domain_advisory::emotion_engine::Journal for EmotionQuiet {
    fn log(&self, _event: &domain_advisory::emotion_engine::JournalEvent, _timeout: Duration) -> Result<(), domain_advisory::EmotionError> {
        Ok(())
    }
    fn persist_emergency_atomic(&self, _events: &[domain_advisory::emotion_engine::JournalEvent], _timeout: Duration) -> Result<(), domain_advisory::EmotionError> {
        Ok(())
    }
}

#[allow(dead_code)]
fn refusing(name: &'static str) -> (String, Arc<dyn adapter_registry::ManagedAdapter>) {
    (name.to_owned(), Arc::new(RefusingChain { name }))
}

fn hybrid_self_check() -> Result<(), String> {
    let (public, private) = adapter_integrity::gen_keypair().map_err(|error| error.to_string())?;
    let mut message = adapter_integrity::DOMAIN_CTX.to_vec();
    message.extend_from_slice(b"\nskye-boot/v1\nsolana\nbitcoin\nethereum\nmonero\nusdc\n");
    let signature = adapter_integrity::sign_hybrid(&private, &message).map_err(|error| error.to_string())?;
    drop(private);
    let good = adapter_observe::CorePqVerifier::new(
        public.clone(),
        vec![adapter_integrity::HybridSeal { message: message.clone(), signature: signature.clone() }],
    );
    let report = good.check().map_err(|error| error.to_string())?;
    if report.verified != 1 || report.failed != 0 {
        return Err("hybrid boot seal did not verify".into());
    }
    message.push(b'x');
    let bad = adapter_observe::CorePqVerifier::new(
        public,
        vec![adapter_integrity::HybridSeal { message, signature }],
    );
    let bad_report = bad.check().map_err(|error| error.to_string())?;
    if bad_report.failed == 0 {
        return Err("a tampered hybrid seal was accepted".into());
    }
    Ok(())
}

struct HybridModule;

impl bootstrap::BootModule for HybridModule {
    fn name(&self) -> &str { "hybrid-pqc" }
    fn ready(&self, _timeout: Duration) -> Result<(), bootstrap::BootstrapError> {
        hybrid_self_check().map_err(|message| bootstrap::BootstrapError { message, context: BTreeMap::new() })
    }
    fn status(&self) -> bootstrap::ModuleStatus {
        bootstrap::ModuleStatus {
            name: "hybrid-pqc".into(),
            healthy: true,
            detail: "self-test, not an operator baseline".into(),
        }
    }
    fn flush(&self, _emergency: bool, _timeout: Duration) -> Result<(), bootstrap::BootstrapError> { Ok(()) }
}

struct NameFold;

impl bootstrap::WiringDigest for NameFold {
    fn leaf(&self, name: &str, mono_ms: u64) -> Result<String, bootstrap::BootstrapError> {
        Ok(format!("{name}:{mono_ms}"))
    }
    fn fold(&self, previous: Option<&str>, leaf: &str) -> Result<String, bootstrap::BootstrapError> {
        Ok(match previous {
            Some(previous) => format!("{previous}|{leaf}"),
            None => leaf.to_owned(),
        })
    }
}

struct QuietBootJournal;
impl bootstrap::Journal for QuietBootJournal {
    fn append(&self, _event: &bootstrap::JournalEvent, _timeout: Duration) -> Result<(), bootstrap::BootstrapError> { Ok(()) }
}

struct RefusingChain { name: &'static str }
impl adapter_registry::ManagedAdapter for RefusingChain {
    fn name(&self) -> &str { self.name }
    fn wait_ready(&self, _timeout: Duration) -> Result<(), adapter_registry::RegistryError> { Ok(()) }
    fn health(&self, _timeout: Duration) -> Result<adapter_registry::AdapterHealth, adapter_registry::RegistryError> {
        Ok(adapter_registry::AdapterHealth {
            name: self.name.into(),
            healthy: true,
            equity_atomic: 0,
            detail: "memory adapter refuses broadcast".into(),
        })
    }
    fn flush(&self, _timeout: Duration) -> Result<(), adapter_registry::RegistryError> { Ok(()) }
}

struct QuietRegistryJournal;
impl adapter_registry::Journal for QuietRegistryJournal {
    fn append(&self, _event: &adapter_registry::JournalEvent, _timeout: Duration) -> Result<(), adapter_registry::RegistryError> { Ok(()) }
}

struct HybridStep;
impl integration_manager::IntegrationStep for HybridStep {
    fn name(&self) -> &'static str { "hybrid-pqc" }
    fn dependencies(&self) -> &'static [&'static str] { &["hybrid-pqc"] }
    fn wire(&self, context: &integration_manager::IntegrationContext<'_>) -> Result<integration_manager::StepResult, integration_manager::IntegrationError> {
        if !context.services.contains("hybrid-pqc") {
            return Err(integration_manager::IntegrationError::new(
                integration_manager::ErrorKind::Dependency,
                "hybrid verifier was not registered",
                false,
            ));
        }
        Ok(integration_manager::StepResult::Wired {
            detail: "Ed25519+ML-DSA-65 self-test passed; not an operator baseline".into(),
        })
    }
}

struct QuietIntegrationJournal;
impl integration_manager::Journal for QuietIntegrationJournal {
    fn append(&self, _event: &integration_manager::JournalEvent, _timeout: Duration) -> Result<(), integration_manager::IntegrationError> { Ok(()) }
    fn persist_emergency_atomic(&self, _events: &[integration_manager::JournalEvent], _timeout: Duration) -> Result<(), integration_manager::IntegrationError> { Ok(()) }
}

type AppParts = (
    Arc<dyn app::Journal>,
    HashMap<String, Arc<dyn app::AdapterFactory>>,
);
type RegistryParts = (
    Arc<dyn adapter_registry::Journal>,
    adapter_registry::RegistryPolicy,
);

fn wire(
    app_parts: Option<AppParts>,
    registry_parts: Option<RegistryParts>,
    adapters: Vec<(String, Arc<dyn adapter_registry::ManagedAdapter>)>,
) -> Option<()> {
    let (journal, factories) = app_parts?;
    let app = app::App::new(journal, factories).ok()?;
    let (registry_journal, policy) = registry_parts?;
    let registry = adapter_registry::AdapterRegistry::new(registry_journal, policy).ok()?;
    registry.boot(adapters).ok()?;
    app.create_all_adapters().ok()?;
    let _ = bootstrap::BOOTSTRAP_VERSION;
    Some(())
}

fn name_adapters() {
    let _ = (
        chain_adapters::Bitcoinchainadapter::SCHEMA_VERSION,
        chain_adapters::ChainExecutionAdapter::SCHEMA_VERSION,
        chain_adapters::EthChainAdapter::VERSION,
        chain_adapters::priority_lane_strategy_v2::VERSION,
        adapter_ethereum::Etherumadapter::SCHEMA_VERSION,
        adapter_solana::SolanaChainAdapter::SCHEMA_VERSION,
        adapter_solana::SolanaShredAdapter::VERSION,
        adapter_utxo::utxo_rpc_adapter::VERSION,
        adapter_monero::VERSION,
        adapter_monero::clsag_codec_is_bound(),
        adapter_sdk::VERSION,
        adapter_sdk::primary_stack(),
        adapter_rpc::rpc_selector::VERSION,
        adapter_rpc::high_quality_chain_connection::VERSION,
        std::any::type_name::<adapter_model::mind_adapter::AdapterConfig>(),
        adapter_observe::core_mcp_adapter::VERSION,
        adapter_observe::redteam_mcp_adapter::VERSION,
        std::any::type_name::<adapter_observe::CorePqVerifier>(),
        std::any::type_name::<adapter_jsonrpc::HttpJsonRpc>(),
        adapter_integrity::crypto::ALGO_ID,
    );
}

fn resident_exit() -> i32 {
    let policy = match production::LivePolicy::load() {
        Ok(policy) => policy,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    if let Err(message) = confine_live_desk(&policy) {
        eprintln!("[skye] {message}");
        return 2;
    }
    resident_loop(&policy)
}

fn resident_loop(policy: &production::LivePolicy) -> i32 {
    if let Err(message) = compose() {
        eprintln!("[skye] {message}");
        return 2;
    }
    println!("{}", quote::probe());
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let ticks = std::env::var("SKYE_TICKS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(policy.ticks)
        .clamp(1, 400);
    let run_secs = std::env::var("SKYE_RUN_SECS").ok().and_then(|value| value.parse::<u64>().ok()).unwrap_or(0).min(900);
    let mut desk = resident::DeskLoop::new();
    let mut reading = resident::Reading {
        pair: "xmr_btc",
        spot_sats: 0,
        bid_sats: 0,
        ask_sats: 0,
        btc_sats: 0,
        eth_wei: 0,
        base_wei: 0,
        sol_lamports: 0,
        usdc_atomic: 0,
        tx_sats: 0,
        yield_bps: 0,
        debug: "0",
    };
    let mut tape_book = tape::Tape::new();
    let mut holders = pattern::Desk::new();
    ingest(&mut holders);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(run_secs);
    let mut index = 0_u64;
    let mut last_act = "none";
    while if run_secs == 0 { index < ticks } else { Instant::now() < deadline } {
        let quote = if production::offline() {
            None
        } else {
            tape_book.fetch()
        };
        if let Some(quote) = &quote {
            if quote.btc != 0 {
                let sats = i128::from(quote.xmr).saturating_mul(100_000_000) / i128::from(quote.btc.max(1));
                reading.spot_sats = u64::try_from(sats).unwrap_or(0);
            }
            reading.bid_sats = reading.spot_sats;
            reading.ask_sats = reading.spot_sats.saturating_add(reading.spot_sats / 1_000);
            reading.tx_sats = reading.spot_sats;
            reading.btc_sats = u64::try_from(quote.btc.max(0)).unwrap_or(0);
            reading.debug = if quote.btc_d != 0 || quote.eth_d != 0 || quote.sol_d != 0 || quote.xmr_d != 0 || quote.prints != 0 {
                "move"
            } else if index == 0 {
                "open"
            } else {
                "0"
            };
        } else {
            reading.spot_sats = 0;
            reading.debug = "miss";
        }
        let act = resident::decide(reading.spot_sats, reading.bid_sats, reading.yield_bps, reading.tx_sats != 0);
        if reading.debug == "0" && last_act != "none" && act != last_act {
            reading.debug = "act";
        }
        last_act = act;
        let decided = resident::decide(reading.spot_sats, reading.bid_sats, reading.yield_bps, reading.tx_sats != 0);
        let tick = match desk.hold_tick() {
            Ok(tick) => tick,
            Err(message) => {
                eprintln!("[skye] {message}");
                return 2;
            }
        };
        let broadcast = match production::maybe_broadcast(policy, decided, &tick) {
            Ok(sent) => sent,
            Err(message) => {
                eprintln!("[skye] {message}");
                return 2;
            }
        };
        match desk.pass_broadcast(&reading, broadcast) {
            Ok(act) => {
                if let Some(quote) = &quote {
                    let (pattern, orderly, silent, hush, unusual, jammed) = match holders.card() {
                        Some(card) => (card.answer, card.orderly, card.silent, card.hush, card.unusual, card.jammed),
                        None => ("unsealed", 0, 0, 0, 0, 0),
                    };
                    println!(
                        "pass={} label=skye btc={} btc_d={} eth={} eth_d={} sol={} sol_d={} xmr={} xmr_d={} prints={} card={pattern} orderly={orderly} silent={silent} hush={hush} unusual={unusual} jammed={jammed} debug={} act={act}",
                        index + 1,
                        quote.text[0],
                        money(quote.btc_d),
                        quote.text[1],
                        money(quote.eth_d),
                        quote.text[2],
                        money(quote.sol_d),
                        quote.text[3],
                        money(quote.xmr_d),
                        quote.prints,
                        reading.debug
                    );
                } else {
                    println!("pass={} tape=miss debug=miss act={act}", index + 1);
                }
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            Err(_) => {
                eprintln!("[skye] resident pass refused");
                return 2;
            }
        }
        index = index.saturating_add(1);
        if run_secs > 0 {
            let target = started + Duration::from_secs(index);
            if let Some(rest) = target.checked_duration_since(Instant::now()) {
                std::thread::sleep(rest);
            }
        }
    }
    println!("{}", desk.health());
    print!("{}", desk.metrics());
    let lines = desk.journal().to_vec();
    if resident::replay(&lines) != index || index == 0 {
        eprintln!("[skye] resident journal missed a pass");
        return 2;
    }
    desk.shutdown();
    0
}

fn ingest(desk: &mut pattern::Desk) {
    let Ok(path) = std::env::var("SKYE_HOLDERS") else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        match kind {
            "raise" => {
                desk.note(pattern::Fact::Raise);
            }
            "prepare" => {
                let now = parts.next().and_then(|value| value.parse::<u64>().ok()).unwrap_or(0);
                let _ = desk.prepare(now);
            }
            "submit" => {
                let now = parts.next().and_then(|value| value.parse::<u64>().ok()).unwrap_or(0);
                let _ = desk.submit(now);
            }
            "revise" => {
                let _ = desk.revise(parts.next().unwrap_or("none"));
            }
            "orderly" | "silent" | "group" | "buy" => {
                let Some(holder) = holder_from(&mut parts) else {
                    continue;
                };
                let fact = match kind {
                    "buy" => pattern::Fact::Buy { holder },
                    "silent" => pattern::Fact::Exit { conduct: pattern::Conduct::Silent, holder },
                    "group" => pattern::Fact::Exit { conduct: pattern::Conduct::Group, holder },
                    _ => pattern::Fact::Exit { conduct: pattern::Conduct::Orderly, holder },
                };
                desk.note(fact);
            }
            _ => {}
        }
    }
}

fn holder_from<'a>(parts: &mut impl Iterator<Item = &'a str>) -> Option<pattern::Holder> {
    let balance = parts.next()?.parse().ok()?;
    let tokens = parts.next()?.parse().ok()?;
    let nfts = parts.next()?.parse().ok()?;
    let buys = parts.next()?.parse().ok()?;
    let in_profit = parts.next()? == "1";
    let hush = parts.next()? == "1";
    Some(pattern::Holder { balance, tokens, nfts, buys, in_profit, hush })
}

fn money(delta: i64) -> String {
    let negative = delta < 0;
    let value = delta.unsigned_abs();
    format!("{}{}.{:08}", if negative { "-" } else { "+" }, value / 100_000_000, value % 100_000_000)
}

fn session_exit() -> i32 {
    let raw = match std::env::var("SKYE_SESSION_SECS") {
        Err(_) => 60,
        Ok(value) => match value.parse::<u64>() {
            Ok(parsed) => parsed,
            Err(_) => {
                eprintln!("[skye] SKYE_SESSION_SECS is not a number");
                return 2;
            }
        },
    };
    let bound = match domain_execution::session_cast::bound_session(raw) {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("[skye] {err}");
            return 2;
        }
    };
    if let Err(err) = session_budget() {
        eprintln!("[skye] {err}");
        return 2;
    }
    if let Err(err) = session_token_gate() {
        eprintln!("[skye] {err}");
        return 2;
    }
    let pathway = match adapter_jsonrpc::default_pathway() {
        Ok(pathway) => pathway,
        Err(err) => {
            eprintln!("[skye] {err}");
            return 2;
        }
    };
    let gate = runner::GateInput::from_env();
    let signer = if gate.profit_ready { "ready" } else { "held" };
    println!(
        "[skye] session_secs={bound} signer={signer} network={} pathway={} hsm_token={} broadcast=no",
        pathway.network, pathway.signer, pathway.hsm_token
    );
    0
}

fn session_token_gate() -> Result<(), &'static str> {
    let Ok(raw) = std::env::var("SKYE_EXPECTED_VALUE") else {
        return Ok(());
    };
    let expected = raw
        .parse::<u128>()
        .map_err(|_| "SKYE_EXPECTED_VALUE is not a number")?;
    let cost = match std::env::var("SKYE_TOKEN_COST") {
        Err(_) => 0,
        Ok(value) => value
            .parse::<u128>()
            .map_err(|_| "SKYE_TOKEN_COST is not a number")?,
    };
    domain_execution::session_cast::authorize_provider_call(expected, cost)
}

fn session_budget() -> Result<(), &'static str> {
    let step = match std::env::var("SKYE_STEP_COST") {
        Err(_) => return Ok(()),
        Ok(value) => parse_budget(&value)?,
    };
    let spent = match std::env::var("SKYE_BUDGET_SPENT") {
        Ok(value) => parse_budget(&value)?,
        Err(_) => return Err("SKYE_BUDGET_SPENT is required before a priced step"),
    };
    let cap = match std::env::var("SKYE_BUDGET_CAP") {
        Ok(value) => parse_budget(&value)?,
        Err(_) => return Err("SKYE_BUDGET_CAP is required before a priced step"),
    };
    domain_execution::session_cast::budget_allows(spent, step, cap)
}

fn parse_budget(value: &str) -> Result<u128, &'static str> {
    value
        .parse()
        .map_err(|_| "session budget is not a number")
}

pub(crate) fn runner_exit(mode: domain_capital::ExecutionMode) -> i32 {
    let policy = production::LivePolicy::load().ok();
    let policy_armed = policy.as_ref().is_some_and(|loaded| loaded.signer == "hsm" || loaded.signer == "kms");
    if mode == domain_capital::ExecutionMode::Live
        && !policy_armed
        && std::env::var("SKYE_LIVE_CONFIRM").ok().as_deref() != Some("yes")
    {
        eprintln!("[skye] live mode requires the policy gate or SKYE_LIVE_CONFIRM=yes");
        return 2;
    }
    let passphrase = match std::env::var("SKYE_SIGNER_PASSPHRASE") {
        Ok(value) if value.len() >= 8 => value,
        _ if mode == domain_capital::ExecutionMode::Live => "hsm-session".to_owned(),
        _ => {
            eprintln!("[skye] SKYE_SIGNER_PASSPHRASE is required");
            return 2;
        }
    };
    let key_dir = match env_path("SKYE_KEY_DIR").or_else(|| policy.as_ref().map(|loaded| loaded.key_dir.clone())) {
        Some(path) => path,
        None => {
            eprintln!("[skye] SKYE_KEY_DIR is required");
            return 2;
        }
    };
    let read_dir = env_path("SKYE_READ_ROOT").unwrap_or_else(|| key_dir.clone());
    let journal = match env_path("SKYE_JOURNAL_DIR").or_else(|| policy.as_ref().map(|loaded| loaded.journal_dir.clone())) {
        Some(path) => path,
        None => {
            eprintln!("[skye] SKYE_JOURNAL_DIR is required");
            return 2;
        }
    };
    if std::fs::create_dir_all(&journal).is_err() || std::fs::create_dir_all(&key_dir).is_err() {
        eprintln!("[skye] could not create the key or journal directory");
        return 2;
    }
    let chain_name = std::env::var("SKYE_CHAIN").unwrap_or_else(|_| {
        policy
            .as_ref()
            .map(|loaded| loaded.chain.clone())
            .unwrap_or_else(|| "ethereum".to_owned())
    });
    let payload = if mode == domain_capital::ExecutionMode::Live {
        match std::env::var("SKYE_RAW_TX_HEX") {
            Ok(value) => value.into_bytes(),
            Err(_) => match production::LivePolicy::load().and_then(|policy| production::signed_plan_payload(&policy)) {
                Ok(value) => value,
                Err(err) => {
                    eprintln!("[skye] {err}");
                    return 2;
                }
            },
        }
    } else {
        Vec::new()
    };
    if let Err(err) = runner::require_desk_plan(&chain_name) {
        eprintln!("[skye] {err}");
        return 2;
    }
    let rpc_url = if mode == domain_capital::ExecutionMode::Live {
        match std::env::var("SKYE_RPC_URL") {
            Ok(value) => value,
            Err(_) => match adapter_jsonrpc::default_dial_url(&chain_name) {
                Ok(value) => value,
                Err(err) => {
                    eprintln!("[skye] {err}");
                    return 2;
                }
            },
        }
    } else {
        String::new()
    };
    let signer = match open_signer(&key_dir, &passphrase) {
        Ok(signer) => signer,
        Err(err) => {
            eprintln!("[skye] signer refused: {err}");
            return 2;
        }
    };
    let ports = connect_ports(mode);
    let confined = adapter_integrity::trading_sandbox::confine_trading(
        &adapter_integrity::trading_sandbox::TradingPaths {
            read_dir: &read_dir,
            journal_dir: &journal,
            connect_ports: &ports,
        },
    );
    if let Err(err) = confined {
        eprintln!("[skye] {}", err.diagnostic);
        return err.code;
    }
    let asset = chain_asset();
    let http = std::env::var("SKYE_PRICE_URL").ok();
    let tagged = production::LivePolicy::load()
        .map(|policy| production::TaggedTapeFeed::with_host(&policy.price_source, &policy.price_host))
        .unwrap_or_else(|_| production::TaggedTapeFeed::new("binance"));
    let fixture = adapter_price::desk_feed(asset, http.as_deref());
    let price: &dyn port_price::PriceFeed = if mode == domain_capital::ExecutionMode::Live && http.is_none() {
        &tagged
    } else {
        match fixture.as_ref() {
            Ok(feed) => feed,
            Err(err) => {
                eprintln!("[skye] price feed refused: {err:?}");
                return 2;
            }
        }
    };
    let mut broadcast = |bytes: &[u8]| match mode {
        domain_capital::ExecutionMode::DryRun => Err("dry-run does not broadcast".into()),
        domain_capital::ExecutionMode::Live => live_send(bytes, &rpc_url),
    };
    let mut gate = runner::GateInput::from_env();
    if let Ok(policy) = production::LivePolicy::load() {
        let policy_gate = policy.gate();
        if gate.approver_a.is_empty() {
            gate.approver_a = policy_gate.approver_a;
        }
        if gate.approver_b.is_empty() {
            gate.approver_b = policy_gate.approver_b;
        }
        if !gate.profit_ready {
            gate.profit_ready = policy_gate.profit_ready;
        }
        if gate.owner_signature.is_empty() {
            gate.owner_signature = policy_gate.owner_signature;
        }
        gate.cap_atomic = policy_gate.cap_atomic;
        gate.notional_atomic = policy_gate.notional_atomic;
    }
    let mut breaker = runner::GateBreaker::new();
    let mut pass = runner::GatePass {
        gate: &gate,
        breaker: &mut breaker,
    };
    match runner::run_plan(
        mode,
        signer,
        price,
        asset,
        &payload,
        &mut pass,
        &mut broadcast,
    ) {
        Ok(outcome) => {
            println!(
                "mode={:?} sent_attempts={} price_atomic={} key_id={}",
                mode, outcome.sent_attempts, outcome.price_atomic, outcome.key_id
            );
            0
        }
        Err(err) => {
            eprintln!("[skye] {err}");
            2
        }
    }
}

pub(crate) fn live_send(bytes: &[u8], rpc_url: &str) -> Result<(), String> {
    if !std::hint::black_box(domain_capital::ADR_0010_SIGNED)
        || !std::hint::black_box(domain_capital::TESTNET_CYCLE_RECORDED)
    {
        let _ = bytes;
        return Err(
            "live send refused until ADR-0010 is signed and the testnet cycle is recorded".into(),
        );
    }
    if rpc_url.is_empty() {
        return Err("SKYE_RPC_URL is required".into());
    }
    let url = rpc_url;
    let text = std::str::from_utf8(bytes).map_err(|_| "payload is not utf-8".to_owned())?;
    let venue_name = std::env::var("SKYE_CHAIN").unwrap_or_else(|_| "ethereum".to_owned());
    let venue = adapter_jsonrpc::venue(&venue_name)
        .map_err(|_| "SKYE_CHAIN must be ethereum, bitcoin, or solana".to_owned())?;
    let mut reads = split_env("SKYE_READ_URLS");
    if reads.is_empty()
        && let Ok(defaults) = adapter_jsonrpc::default_read_urls(&venue_name) {
            reads = defaults;
        }
    let domains = split_env("SKYE_ADMIN_DOMAINS");
    let providers = if domains.is_empty() {
        reads
            .iter()
            .map(|url| adapter_jsonrpc::ReadProvider {
                name: url.clone(),
                admin_domain: url.clone(),
            })
            .collect::<Vec<_>>()
    } else if domains.len() != reads.len() {
        return Err("SKYE_ADMIN_DOMAINS must match SKYE_READ_URLS".into());
    } else {
        reads
            .iter()
            .zip(domains.iter())
            .map(|(url, domain)| adapter_jsonrpc::ReadProvider {
                name: url.clone(),
                admin_domain: domain.clone(),
            })
            .collect()
    };
    let outcome = adapter_jsonrpc::live_broadcast(venue, text, url, &providers).map_err(|err| {
        if let adapter_jsonrpc::BroadcastError::Halted { audit, .. } = &err
            && let Ok(dir) = std::env::var("SKYE_JOURNAL_DIR") {
                let _ = adapter_jsonrpc::append_audit(std::path::Path::new(&dir), audit.as_ref());
            }
        format!("{err:?}")
    })?;
    if let Ok(dir) = std::env::var("SKYE_JOURNAL_DIR") {
        adapter_jsonrpc::append_audit(std::path::Path::new(&dir), &outcome.audit)
            .map_err(|err| format!("{err:?}"))?;
    }
    println!("broadcast {}", outcome.result);
    Ok(())
}

fn split_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn open_signer(
    key_dir: &std::path::Path,
    passphrase: &str,
) -> Result<adapter_signer::ConfiguredSigner, String> {
    let selected = std::env::var("SKYE_SIGNER_BACKEND").unwrap_or_else(|_| {
        if std::env::args().any(|arg| arg == "--dry-run") {
            "software".to_owned()
        } else {
            "hsm".to_owned()
        }
    });
    let kind = adapter_signer::backend_kind(&selected).map_err(|err| err.to_string())?;
    let kms_url = std::env::var("SKYE_KMS_URL").ok();
    let kms_key = std::env::var("SKYE_KMS_KEY_ID").ok();
    let kms_pub = std::env::var("SKYE_KMS_PUBLIC_HEX").ok();
    let kms = match (kms_url, kms_key, kms_pub) {
        (Some(url), Some(key_id), Some(public_hex)) => Some(adapter_signer::KmsConfig { url, key_id, public_hex }),
        _ if matches!(kind, adapter_signer::BackendKind::Kms) => {
            return Err("kms requires SKYE_KMS_URL, SKYE_KMS_KEY_ID, and SKYE_KMS_PUBLIC_HEX".into());
        }
        _ => None,
    };
    adapter_signer::open_backend(kind, key_dir, passphrase, kms.as_ref()).map_err(|err| err.to_string())
}

fn chain_asset() -> &'static str {
    match std::env::var("SKYE_CHAIN").ok().as_deref() {
        Some("bitcoin") => "BTC",
        Some("solana") => "SOL",
        _ => "ETH",
    }
}

fn connect_ports(mode: domain_capital::ExecutionMode) -> Vec<u16> {
    if mode != domain_capital::ExecutionMode::Live {
        return Vec::new();
    }
    let mut ports = Vec::new();
    if let Ok(url) = std::env::var("SKYE_RPC_URL")
        && let Some((_, port_text)) = url.rsplit_once(':')
            && let Ok(port) = port_text.parse::<u16>()
                && port != 0 {
                    ports.push(port);
                }
    if let Ok(list) = std::env::var("SKYE_CONNECT_PORTS") {
        for part in list.split(',') {
            if let Ok(port) = part.trim().parse::<u16>()
                && port != 0 && !ports.contains(&port) {
                    ports.push(port);
                }
        }
    }
    if ports.is_empty() {
        ports.push(443);
    }
    ports
}

fn env_path(name: &str) -> Option<std::path::PathBuf> {
    std::env::var(name).ok().map(std::path::PathBuf::from)
}

fn e2e_exit() -> i32 {
    match domain_execution::e2e_dry_run() {
        Ok(steps) => {
            for step in steps {
                println!("e2e-artifact {step}");
            }
            0
        }
        Err(err) => {
            eprintln!("[skye] e2e dry-run failed: {err}");
            2
        }
    }
}

fn best_effort_exit(args: &mut impl Iterator<Item = String>) -> i32 {
    let Some(journal) = args.next() else {
        eprintln!("[skye] best-effort needs a directory to record the Landlock ABI");
        return 2;
    };
    let journal = std::path::PathBuf::from(journal);
    if std::fs::create_dir_all(&journal).is_err() {
        eprintln!("[skye] best-effort directory was not created");
        return 2;
    }
    match adapter_integrity::trading_sandbox::record_best_effort(&journal) {
        Ok(note) => {
            println!("{note}");
            0
        }
        Err(err) => {
            eprintln!("[skye] {}", err.diagnostic);
            err.code
        }
    }
}

fn confine_exit(args: &mut impl Iterator<Item = String>) -> i32 {
    let Some(read) = args.next() else {
        eprintln!("[skye] confine-self-test needs a read dir and a journal dir");
        return 2;
    };
    let Some(journal) = args.next() else {
        eprintln!("[skye] confine-self-test needs a journal dir");
        return 2;
    };
    let read = std::path::PathBuf::from(read);
    let journal = std::path::PathBuf::from(journal);
    match adapter_integrity::trading_sandbox::confine_trading(
        &adapter_integrity::trading_sandbox::TradingPaths {
            read_dir: &read,
            journal_dir: &journal,
            connect_ports: &[],
        },
    ) {
        Ok(()) => match std::fs::write(journal.join("confined.txt"), b"confined\n") {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("[skye] journal write failed after confine: {err}");
                adapter_integrity::EX_SANDBOX_MISCONFIGURED
            }
        },
        Err(err) => {
            eprintln!("[skye] {}", err.diagnostic);
            err.code
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn memory_boot_runs_the_pipeline() {
        assert!(crate::memory::boot().is_ok());
    }

    #[test]
    fn lineage_runs_the_historical_wiring_and_the_hybrid_self_test() {
        assert!(crate::lineage().is_ok());
    }

    #[test]
    fn an_empty_composition_still_refuses() {
        assert!(super::wire(None, None, Vec::new()).is_none());
    }
}

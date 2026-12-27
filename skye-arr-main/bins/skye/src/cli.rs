//! Argv surface for `skye` and `ray`. Old top-level flags hard-exit.

use std::path::PathBuf;

use crate::strategy::{Decision, LiveStrategy, PaperStrategy, RiskState, run_loop};

/// `skye` argv after the program name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SkyeCmd {
    /// No words. Resident live loop.
    Bare,
    /// `skye run` and the flags that moved under it.
    Run(RunFlags),
    /// `skye trade`.
    Trade,
    /// Read-only quote. Does not dial.
    UsdcQuote,
    /// Read-only associated-token balance. Does not dial.
    AtaBalance,
    /// Print the lowercase command list.
    Help,
    /// A legacy flag. The process prints the new form and exits 2.
    Legacy(&'static str),
    /// Local loopback dashboard. Does not broadcast.
    Dashboard,
    /// Not a new-surface command. The historical desk handles it.
    Historical,
}

/// `ray` argv after the program name. Not an alias of [`SkyeCmd`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RayCmd {
    /// No words. Paper loop.
    Bare,
    /// `ray run`.
    Run,
    /// `ray trade`. Never signs.
    Trade,
    /// Read-only quote.
    UsdcQuote,
    /// Read-only balance.
    AtaBalance,
    /// Usage.
    Help,
}

/// Flags under `run`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RunFlags {
    /// `--help`.
    pub help: bool,
    /// `--live`.
    pub live: bool,
    /// `--dry-run`.
    pub dry_run: bool,
    /// `--session`.
    pub session: bool,
    /// `--arb-probe`.
    pub arb_probe: bool,
    /// `--arb-live`.
    pub arb_live: bool,
    /// `--probe`. The old binary had no such flag.
    pub probe: bool,
    /// `--best-effort` plus its directory argument.
    pub best_effort: bool,
    /// `--confine-self-test` plus its path arguments.
    pub confine: bool,
    /// Words after the flag that consumes them.
    pub rest: Vec<String>,
}

const LEGACY: &[(&str, &str)] = &[
    ("--run", "skye run"),
    ("--live", "skye run --live"),
    ("--dry-run", "skye run --dry-run"),
    ("--usdc-quote", "skye usdc-quote"),
    ("--ata-balance", "skye ata-balance"),
    ("--session", "skye run --session"),
    ("--arb-probe", "skye run --arb-probe"),
    ("--arb-live", "skye run --arb-live"),
    ("--probe", "skye run --probe"),
    ("--best-effort", "skye run --best-effort"),
    ("--confine-self-test", "skye run --confine-self-test"),
];

pub(crate) fn enter_skye() -> i32 {
    let rest: Vec<String> = std::env::args().skip(1).collect();
    match parse_skye(&rest) {
        SkyeCmd::Historical => crate::legacy_desk(),
        other => dispatch_skye(other),
    }
}

pub(crate) fn enter_ray() -> i32 {
    let rest: Vec<String> = std::env::args().skip(1).collect();
    let known = rest.first().is_some_and(|word| {
        matches!(
            word.as_str(),
            "run" | "trade" | "usdc-quote" | "ata-balance" | "help" | "--help" | "-h"
        )
    });
    if !known {
        if let Some(found) = crate::commands::sentence(&rest.join(" ")) {
            return dispatch_ray_sentence(found);
        }
    }
    dispatch_ray(parse_ray(&rest))
}

pub(crate) fn parse_skye(args: &[String]) -> SkyeCmd {
    let Some(first) = args.first() else {
        return SkyeCmd::Bare;
    };
    if let Some((_, form)) = LEGACY.iter().find(|(flag, _)| flag == first) {
        return SkyeCmd::Legacy(form);
    }
    if first.starts_with('-') {
        return SkyeCmd::Historical;
    }
    match first.as_str() {
        "run" => SkyeCmd::Run(parse_run(&args[1..])),
        "trade" => SkyeCmd::Trade,
        "usdc-quote" => SkyeCmd::UsdcQuote,
        "ata-balance" => SkyeCmd::AtaBalance,
        "dashboard" => SkyeCmd::Dashboard,
        "help" | "--help" | "-h" => SkyeCmd::Help,
        _ => SkyeCmd::Historical,
    }
}

pub(crate) fn parse_ray(args: &[String]) -> RayCmd {
    let Some(first) = args.first() else {
        return RayCmd::Bare;
    };
    if first == "--help" || first == "-h" || first == "help" {
        return RayCmd::Help;
    }
    match first.as_str() {
        "run" => RayCmd::Run,
        "trade" => RayCmd::Trade,
        "usdc-quote" => RayCmd::UsdcQuote,
        "ata-balance" => RayCmd::AtaBalance,
        _ => RayCmd::Help,
    }
}

fn parse_run(args: &[String]) -> RunFlags {
    let mut flags = RunFlags {
        help: false,
        live: false,
        dry_run: false,
        session: false,
        arb_probe: false,
        arb_live: false,
        probe: false,
        best_effort: false,
        confine: false,
        rest: Vec::new(),
    };
    let mut iter = args.iter().cloned();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => flags.help = true,
            "--live" => flags.live = true,
            "--dry-run" => flags.dry_run = true,
            "--session" => flags.session = true,
            "--arb-probe" => flags.arb_probe = true,
            "--arb-live" => flags.arb_live = true,
            "--probe" => flags.probe = true,
            "--best-effort" => {
                flags.best_effort = true;
                flags.rest.extend(iter.by_ref());
                break;
            }
            "--confine-self-test" => {
                flags.confine = true;
                flags.rest.extend(iter.by_ref());
                break;
            }
            _ => flags.rest.push(arg),
        }
    }
    flags
}

fn dispatch_skye(cmd: SkyeCmd) -> i32 {
    match cmd {
        SkyeCmd::Historical => crate::legacy_desk(),
        SkyeCmd::Legacy(form) => {
            eprintln!("use {form}");
            2
        }
        SkyeCmd::Bare => {
            println!("strategy=live");
            println!("loop=run_loop");
            let _ = run_loop(&LiveStrategy, &RiskState { gates_clear: false });
            crate::default_exit()
        }
        SkyeCmd::UsdcQuote => crate::usdc_quote_exit(),
        SkyeCmd::AtaBalance => crate::ata_balance_exit(),
        SkyeCmd::Dashboard => crate::dashboard::serve(),
        SkyeCmd::Trade => skye_trade(),
        SkyeCmd::Run(flags) => skye_run(flags),
        SkyeCmd::Help => {
            println!("{}", crate::command_guide());
            0
        }
    }
}

fn dispatch_ray(cmd: RayCmd) -> i32 {
    match cmd {
        RayCmd::Help => {
            println!("{}", crate::command_guide());
            0
        }
        RayCmd::Bare | RayCmd::Run | RayCmd::Trade => paper_hold(),
        RayCmd::UsdcQuote => crate::usdc_quote_exit(),
        RayCmd::AtaBalance => crate::ata_balance_exit(),
    }
}

fn paper_hold() -> i32 {
    println!("strategy=paper");
    println!("loop=run_loop");
    println!("broadcast=0");
    println!("signed=0");
    let decision = run_loop(&PaperStrategy, &RiskState { gates_clear: true });
    if decision != Decision::Hold {
        eprintln!("[ray] paper strategy returned a send");
        return 2;
    }
    0
}

fn dispatch_ray_sentence(found: crate::commands::Sentence) -> i32 {
    use crate::commands::Sentence;
    match found {
        Sentence::Run
        | Sentence::Trade
        | Sentence::Buy
        | Sentence::Sell
        | Sentence::StayOffline => paper_hold(),
        Sentence::RefuseLive => {
            eprintln!("[ray] does not broadcast");
            2
        }
        Sentence::Release => crate::release_hold(),
        Sentence::Ops(verb) => {
            eprintln!("[ray] use skyeray {verb}");
            2
        }
        Sentence::Flag("--usdc-quote") => crate::usdc_quote_exit(),
        Sentence::Flag("--ata-balance") => crate::ata_balance_exit(),
        Sentence::Flag("--dry-run") => {
            println!("mode=DryRun");
            paper_hold()
        }
        Sentence::Flag("--health") => crate::health_exit(),
        Sentence::Flag("--balance") => crate::balance_exit(),
        Sentence::Flag("--check") => crate::check_exit(),
        Sentence::Flag("--provision") => crate::provision_exit(),
        Sentence::Flag("--reconcile") => crate::reconcile_exit(),
        Sentence::Flag("--rotate-keys") => crate::rotate_exit(),
        Sentence::Flag("--venue-status") => crate::venue_status_exit(),
        Sentence::Flag(other) => {
            eprintln!("[ray] {other} is not a paper sentence");
            2
        }
    }
}

fn skye_run(flags: RunFlags) -> i32 {
    if flags.help {
        println!("skye run: live desk");
        println!("strategy=live");
        println!("--dry-run  RunMode::DryRun");
        println!("--live     RunMode::Live");
        return 0;
    }
    println!("strategy=live");
    println!("loop=run_loop");
    let _ = run_loop(
        &LiveStrategy,
        &RiskState {
            gates_clear: live_gate_error().is_none(),
        },
    );
    if flags.confine {
        return crate::confine_exit(&mut flags.rest.into_iter());
    }
    if flags.best_effort {
        return crate::best_effort_exit(&mut flags.rest.into_iter());
    }
    if flags.session {
        return crate::session_exit();
    }
    if flags.arb_live {
        return crate::arb::arb_exit(true);
    }
    if flags.arb_probe {
        return crate::arb::arb_exit(false);
    }
    if flags.probe {
        eprintln!("[skye] --probe is not a desk command");
        return 2;
    }
    if flags.live {
        println!("mode=Live");
        println!("RunMode::Live");
        let journal = journal_dir();
        let _ = probe_landlock(&journal);
        if let Some(message) = live_gate_error() {
            eprintln!("[skye] {message}");
            return 2;
        }
        return crate::runner_exit(domain_capital::ExecutionMode::Live);
    }
    if flags.dry_run {
        println!("mode=DryRun");
        println!("RunMode::DryRun");
        return crate::runner_exit(domain_capital::ExecutionMode::DryRun);
    }
    crate::resident_exit()
}

fn skye_trade() -> i32 {
    println!("strategy=live");
    println!("loop=run_loop");
    if let Some(message) = live_gate_error() {
        eprintln!("[skye] {message}");
        return 2;
    }
    let decision = run_loop(&LiveStrategy, &RiskState { gates_clear: true });
    if decision != Decision::Send {
        eprintln!("[skye] live strategy held the trade");
        return 2;
    }
    crate::runner_exit(domain_capital::ExecutionMode::Live)
}

fn journal_dir() -> PathBuf {
    match std::env::var("SKYE_JOURNAL_DIR") {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(".skye/journal"),
    }
}

fn probe_landlock(journal: &std::path::Path) -> i32 {
    let read = match std::env::var("SKYE_READ_ROOT") {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => journal.to_path_buf(),
    };
    if std::fs::create_dir_all(journal).is_err() || std::fs::create_dir_all(&read).is_err() {
        eprintln!("[skye] could not create the journal directory");
        return 2;
    }
    match adapter_integrity::trading_sandbox::confine_trading(
        &adapter_integrity::trading_sandbox::TradingPaths {
            read_dir: &read,
            journal_dir: journal,
            connect_ports: &[443],
        },
    ) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[skye] {}", err.diagnostic);
            err.code
        }
    }
}

/// Live funding gate at the CLI. `None` means the signature and credit pass.
pub(crate) fn live_gate_error() -> Option<String> {
    let sig = std::env::var("SKYE_OWNER_SIG").unwrap_or_default();
    if !owner_sig_ok(&sig) {
        return Some("SKYE_OWNER_SIG must be hex of at least 32 bytes".to_owned());
    }
    let notional = match std::env::var("SKYE_NOTIONAL_ATOMIC") {
        Ok(value) => value.parse::<u128>().unwrap_or(0),
        Err(_) => 1,
    };
    if let Ok(credit) = std::env::var("SKYE_JOURNAL_CREDIT") {
        let credit = credit.parse::<u128>().unwrap_or(0);
        if credit < notional {
            return Some(format!(
                "journal credit {credit} is below funded notional {notional}"
            ));
        }
    }
    None
}

fn owner_sig_ok(sig: &str) -> bool {
    sig.len() >= 64
        && sig.len().is_multiple_of(2)
        && sig.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn skye_and_ray_parse_as_different_commands() {
        let skye = parse_skye(&owned(&["run", "--live"]));
        let ray = parse_ray(&owned(&["run", "--help"]));
        assert_eq!(
            skye,
            SkyeCmd::Run(RunFlags {
                help: false,
                live: true,
                dry_run: false,
                session: false,
                arb_probe: false,
                arb_live: false,
                probe: false,
                best_effort: false,
                confine: false,
                rest: vec![],
            })
        );
        assert_eq!(ray, RayCmd::Run);
        assert!(matches!(parse_skye(&owned(&["trade"])), SkyeCmd::Trade));
        assert!(matches!(parse_ray(&owned(&["trade"])), RayCmd::Trade));
        assert!(matches!(
            parse_skye(&owned(&["--live"])),
            SkyeCmd::Legacy("skye run --live")
        ));
    }

    #[test]
    fn owner_sig_rejects_short_hex() {
        assert!(!owner_sig_ok("abcd"));
        assert!(!owner_sig_ok("aa"));
        assert!(owner_sig_ok(&"ab".repeat(32)));
    }
}

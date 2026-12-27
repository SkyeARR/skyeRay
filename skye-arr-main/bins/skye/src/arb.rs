//! Operator entry for the tri-leg gate.
//!
//! `--arb` prices, and when the gate is clear and `SKYE_ARB_SIGN=yes`, signs
//! the decision hash with the software signer. It does not build a chain
//! transaction. `--arb-live` signs, then hands `SKYE_RAW_TX_HEX` to the same
//! live runner as `--live` after `SKYE_LIVE_CONFIRM=yes`. That runner keeps
//! the signer, journal, Landlock, profit, and known-network gates.
//!
//! A loss prints `gate=held` with `signer=0` and `broadcast=0`.

use std::path::PathBuf;
use std::process::Command;

use adapter_signer::SoftwareSigner;
use domain_execution::tri_leg::{
    Leg, LegChain, LegNet, LegSide, QuoteOrigin, TriLegDecision, TriLegPlan, apply_observation,
    evaluate, observation_matches, sign_if_clear,
};
use port_signer::PortSigner;

const SIGN_DOMAIN: &[u8] = b"skye-arr/tri-leg/v1";

pub(crate) fn arb_exit(live: bool) -> i32 {
    let plan = match plan_from_env() {
        Ok(plan) => plan,
        Err(message) => {
            eprintln!("[skye] {message}");
            return 2;
        }
    };
    let mut decision = evaluate(&plan);
    if std::env::var("SKYE_ARB_PROBE").ok().as_deref() == Some("yes") {
        decision = apply_observation(&plan, decision, probe(&plan));
    }
    if live
        && decision.hold.is_none()
        && std::env::var("SKYE_LIVE_CONFIRM").ok().as_deref() != Some("yes")
        && crate::production::LivePolicy::load().is_err()
    {
        eprintln!("[skye] live mode requires the policy gate or SKYE_LIVE_CONFIRM=yes");
        print_decision(&decision, 0, 0);
        return 2;
    }
    let signed = if decision.hold.is_some() {
        None
    } else {
        match sign_decision(&decision, live) {
            Ok(bytes) => bytes,
            Err(message) => {
                eprintln!("[skye] {message}");
                return 2;
            }
        }
    };
    let signer_len = signed.as_ref().map(|bytes| bytes.len()).unwrap_or(0);
    let mut broadcast = 0_u8;
    if live && decision.hold.is_none() {
        match broadcast_live(&decision, signed.as_deref()) {
            Ok(()) => broadcast = 1,
            Err(message) => {
                eprintln!("[skye] {message}");
                print_decision(&decision, signer_len, 0);
                write_journal(&decision, signer_len, 0);
                return 2;
            }
        }
    }
    print_decision(&decision, signer_len, broadcast);
    write_journal(&decision, signer_len, broadcast);
    0
}

fn print_decision(decision: &TriLegDecision, signer_len: usize, broadcast: u8) {
    let (gate, reason) = match decision.hold {
        None => ("clear", "none"),
        Some(reason) => ("held", reason.as_str()),
    };
    println!(
        "arb gate={gate} reason={reason} gross={} all_in={} net={} signer={signer_len} broadcast={broadcast} live={}",
        decision.gross,
        decision.all_in,
        decision.net,
        if decision.live_spend_allowed {
            "yes"
        } else {
            "no"
        }
    );
}

fn write_journal(decision: &TriLegDecision, signer_len: usize, broadcast: u8) {
    let Ok(dir) = std::env::var("SKYE_JOURNAL_DIR") else {
        return;
    };
    let path = PathBuf::from(dir).join("tri-leg.txt");
    let (gate, reason) = match decision.hold {
        None => ("clear", "none"),
        Some(reason) => ("held", reason.as_str()),
    };
    let line = format!(
        "gate={gate} reason={reason} gross={} all_in={} net={} signer={signer_len} broadcast={broadcast}\n",
        decision.gross, decision.all_in, decision.net
    );
    let _ = std::fs::write(path, line);
}

fn broadcast_live(decision: &TriLegDecision, signature: Option<&[u8]>) -> Result<(), String> {
    let confirm = if crate::production::LivePolicy::load().is_ok() {
        "yes".to_owned()
    } else {
        std::env::var("SKYE_LIVE_CONFIRM").unwrap_or_default()
    };
    let sent =
        domain_execution::tri_leg::broadcast_if_cleared(decision, signature, &confirm, || {
            if crate::runner_exit(domain_capital::ExecutionMode::Live) == 0 {
                Ok(())
            } else {
                Err("live runner refused the send".to_owned())
            }
        })?;
    if sent {
        Ok(())
    } else {
        Err("live spend is not allowed".to_owned())
    }
}

fn sign_decision(decision: &TriLegDecision, live: bool) -> Result<Option<Vec<u8>>, String> {
    if !live && std::env::var("SKYE_ARB_SIGN").ok().as_deref() != Some("yes") {
        return Ok(None);
    }
    let passphrase = std::env::var("SKYE_SIGNER_PASSPHRASE").map_err(|_| {
        if live {
            "SKYE_SIGNER_PASSPHRASE is required for --arb-live".to_owned()
        } else {
            "SKYE_SIGNER_PASSPHRASE is required when SKYE_ARB_SIGN=yes".to_owned()
        }
    })?;
    if live && passphrase.len() < 8 {
        return Err("SKYE_SIGNER_PASSPHRASE is required for --arb-live".to_owned());
    }
    let opened = std::env::var("SKYE_KEY_DIR").ok();
    if live && opened.is_none() {
        return Err("SKYE_KEY_DIR is required for --arb-live".to_owned());
    }
    let dir = match &opened {
        Some(path) => PathBuf::from(path),
        None => {
            let dir = std::env::temp_dir().join(format!("skye-arb-{}", std::process::id()));
            std::fs::create_dir_all(&dir)
                .map_err(|_| "signer directory was not created".to_owned())?;
            dir
        }
    };
    let signer = if opened.is_some() {
        SoftwareSigner::open(&dir, &passphrase).map_err(|err| format!("signer refused: {err}"))?
    } else {
        SoftwareSigner::generate(&dir, &passphrase)
            .map_err(|err| format!("signer refused: {err}"))?
    };
    sign_if_clear(decision, |bytes| {
        signer
            .sign(SIGN_DOMAIN, bytes)
            .map_err(|_| "software signer refused the decision hash")
    })
    .map_err(str::to_owned)
}

fn plan_from_env() -> Result<TriLegPlan, String> {
    Ok(TriLegPlan {
        buy: Leg {
            chain: LegChain::Solana,
            network: net("SKYE_SOLANA_NET", &["devnet", "mainnet-beta"])?,
            side: LegSide::Buy,
            notional_atomic: env_u128("SKYE_NOTIONAL_ATOMIC")?,
            proceeds_atomic: 0,
            fee_atomic: env_u128("SKYE_BUY_FEE")?,
            origin: QuoteOrigin::DirectChain,
        },
        sell: Leg {
            chain: LegChain::Ethereum,
            network: net("SKYE_ETHEREUM_NET", &["sepolia", "mainnet"])?,
            side: LegSide::Sell,
            notional_atomic: 0,
            proceeds_atomic: env_u128("SKYE_GROSS_ATOMIC")?,
            fee_atomic: env_u128("SKYE_SELL_FEE")?,
            origin: QuoteOrigin::DirectChain,
        },
        settle: Leg {
            chain: LegChain::Bitcoin,
            network: net("SKYE_BITCOIN_NET", &["signet", "mainnet"])?,
            side: LegSide::Settle,
            notional_atomic: 0,
            proceeds_atomic: 0,
            fee_atomic: env_u128("SKYE_SETTLE_FEE")?,
            origin: QuoteOrigin::DirectChain,
        },
        approver_a: std::env::var("SKYE_OWNER")
            .or_else(|_| std::env::var("SKYE_APPROVER_A"))
            .map_err(|_| "SKYE_OWNER or SKYE_APPROVER_A is required")?,
        approver_b: match std::env::var("SKYE_APPROVERS_REQUIRED").ok().as_deref() {
            Some("2") => {
                std::env::var("SKYE_APPROVER_B").map_err(|_| "SKYE_APPROVER_B is required")?
            }
            _ => std::env::var("SKYE_APPROVER_B").unwrap_or_default(),
        },
        approvers_required: match std::env::var("SKYE_APPROVERS_REQUIRED").ok().as_deref() {
            Some("2") => 2,
            _ => 1,
        },
        cap_atomic: env_u128("SKYE_CAP_ATOMIC")?,
        spread_samples_ppm: samples()?,
        band_ceiling_ppm: match std::env::var("SKYE_BAND_CEILING_PPM") {
            Err(_) => 1_000_000,
            Ok(value) => value
                .parse()
                .map_err(|_| "SKYE_BAND_CEILING_PPM is not a number")?,
        },
        model_note: std::env::var("SKYE_MODEL_NOTE").unwrap_or_default(),
    })
}

fn net(name: &str, allowed: &[&str]) -> Result<LegNet, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is required"))?;
    if !allowed.contains(&value.as_str()) {
        return Err(format!("{name} is not a known network"));
    }
    match value.as_str() {
        "devnet" => Ok(LegNet::Devnet),
        "sepolia" => Ok(LegNet::Sepolia),
        "signet" => Ok(LegNet::Signet),
        "mainnet-beta" => Ok(LegNet::MainnetBeta),
        "mainnet" => Ok(LegNet::Mainnet),
        _ => Err(format!("{name} is not a known network")),
    }
}

fn env_u128(name: &str) -> Result<u128, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is required"))?;
    value.parse().map_err(|_| format!("{name} is not a number"))
}

fn samples() -> Result<Vec<u32>, String> {
    let Ok(raw) = std::env::var("SKYE_WELFORD_PPM") else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        if out.len() == 64 {
            return Err("SKYE_WELFORD_PPM has more than 64 samples".into());
        }
        let sample = part
            .trim()
            .parse::<u32>()
            .map_err(|_| "SKYE_WELFORD_PPM is not a number")?;
        out.push(sample);
    }
    Ok(out)
}

fn probe(plan: &TriLegPlan) -> Option<bool> {
    let sol_url = match plan.buy.network {
        LegNet::Devnet => "https://api.devnet.solana.com",
        LegNet::MainnetBeta => "https://api.mainnet-beta.solana.com",
        _ => return None,
    };
    let sol = curl_json(
        sol_url,
        r#"{"jsonrpc":"2.0","id":1,"method":"getGenesisHash"}"#,
    );
    let eth_url = match plan.sell.network {
        LegNet::Sepolia => "https://ethereum-sepolia-rpc.publicnode.com",
        LegNet::Mainnet => "https://ethereum-rpc.publicnode.com",
        _ => return None,
    };
    let eth = curl_json(
        eth_url,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
    );
    let btc_ok = match plan.settle.network {
        LegNet::Signet => curl_get("https://blockstream.info/signet/api/blocks/tip/height")
            .is_some_and(|body| body.trim().bytes().all(|byte| byte.is_ascii_digit())),
        LegNet::Mainnet => curl_get("https://blockstream.info/api/blocks/tip/height")
            .is_some_and(|body| body.trim().bytes().all(|byte| byte.is_ascii_digit())),
        _ => false,
    };
    let sol_hash = sol.as_deref().and_then(json_result);
    let eth_id = eth.as_deref().and_then(json_result);
    let sol_ok =
        sol_hash.is_some_and(|hash| observation_matches(plan.buy.chain, plan.buy.network, hash));
    let eth_ok =
        eth_id.is_some_and(|id| observation_matches(plan.sell.chain, plan.sell.network, id));
    let btc_label = match plan.settle.network {
        LegNet::Signet => "signet",
        LegNet::Mainnet => "main",
        _ => return None,
    };
    let btc_match =
        btc_ok && observation_matches(plan.settle.chain, plan.settle.network, btc_label);
    if sol_hash.is_none() || eth_id.is_none() || !btc_ok {
        return None;
    }
    Some(sol_ok && eth_ok && btc_match)
}

fn json_result(body: &str) -> Option<&str> {
    let key = "\"result\":\"";
    let start = body.find(key)? + key.len();
    let rest = body.get(start..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

fn curl_json(url: &str, body: &str) -> Option<String> {
    let output = Command::new("curl")
        .args([
            "-sf",
            "--max-time",
            "15",
            "-H",
            "content-type: application/json",
            "-d",
            body,
            url,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn curl_get(url: &str) -> Option<String> {
    let output = Command::new("curl")
        .args(["-sf", "--max-time", "15", url])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

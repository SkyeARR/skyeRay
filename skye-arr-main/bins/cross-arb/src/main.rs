//! Operator entry for the Whirlpool arb.
//!
//! `quote` reads the two recorded pools and applies the 10% gate.
//! `verify` re-reads the four devnet signatures and the two signet tags.
//! `build-buy` and `build-sell` print a signed transaction only when the gate
//! has already cleared. They do not choose a new spread.

use std::process::Command;

use adapter_utxo::RpcTransport;

use serde_json::Value;
use sha2::Digest as _;

use cross_arb::{
    ClsagJob, Eip1559, EvmSigner, FOREIGN_VAULT, RECORDED_ROUTES, RECORDED_SOL_OUT, SignetSigner,
    SolanaSigner, b58_encode, basis_clears, basis_target_usdc, bisq_xmr_btc, buy_floor,
    buy_instructions, clears_ten_percent, compile_message, cost_sats, decode_pool, discount_bps,
    exact_input_single, flat_offer, inbound_is_ours, mainnet_address, maker_round_bps,
    naur_delay_ms, naur_index, naur_size, one_time_output, p2wpkh_program, premium_bps,
    proceeds_sats, pubkey, public_keys, quote_exact_input, quote_round_trip, quote_token_out,
    round_trip_clears, sell_instructions, sepolia_quote_call, settlement_tag, sign as clsag_sign,
    signed_transaction, spot_sats, stagenet_address, tape, ten_percent_floor,
    verify as clsag_verify,
};

const DEVNET: &str = "https://api.devnet.solana.com";
const MAINNET_SOL: &str = "https://api.mainnet-beta.solana.com";
const SIGNET: &str = "https://blockstream.info/signet/api";

fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "quote".to_string());
    let result = match command.as_str() {
        "quote" => quote(),
        "verify" => verify(),
        "run" => run(),
        "streak" => streak(),
        "btc" => btc(),
        "fund" => fund(),
        "own" => own(),
        "sol" => sol_main(),
        "settle" => settle_only(),
        "pair" => pair(),
        "usdc" => usdc(),
        "engine" => engine(),
        "basis" => basis(),
        "xmr" => xmr(),
        "p2p" => p2p(),
        "offer" => offer(),
        "build-buy" => build("buy"),
        "build-sell" => build("sell"),
        _ => Err("use quote, verify, run, streak, btc, fund, own, sol, engine, basis, pair, usdc, xmr, p2p, offer, build-buy, or build-sell".into()),
    };
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn quote() -> Result<(), String> {
    for route in RECORDED_ROUTES {
        let buy = fetch_pool(route.buy_pool)?;
        let sell = fetch_pool(route.sell_pool)?;
        if buy.mint_b != sell.mint_b {
            return Err("the two pools are not the same mint".into());
        }
        let sol_back =
            quote_round_trip(u128::from(route.lamports), &buy, &sell).ok_or("quote overflow")?;
        let all_in = u128::from(route.lamports) + 10_000;
        println!(
            "buy={} sell={} lamports={} quote_sol={} clears={}",
            route.buy_pool,
            route.sell_pool,
            route.lamports,
            sol_back,
            clears_ten_percent(sol_back, all_in)
        );
    }
    Ok(())
}

fn verify() -> Result<(), String> {
    let rows = [
        (
            "5StxMFd1UYs8iRjQvrmjaq2cyoZqHWs272pA4RvzsE7YxV6fgBDqkReiZi8Wp3oBv8he2ajG5xvFaXZAteMd6W8H",
            "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt",
            11_742_i128,
            0_i128,
        ),
        (
            "2o294zw8UjrcGdey7Zkp71opU7ywmB4cYA87h16SDdDyAu8UHSt9y5Pf7f2hbbetppRraQKQSkwMACuCWfYPoNvU",
            "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt",
            -11_742,
            405_958,
        ),
        (
            "4t2S2ok2yZCkkstnAZFQjVZXegmVSnY2G2RTSGi7Xba4YZYgWbgoGgsMQkUmejBvfHKQTwyAGWjiNMUQxZw7nA5r",
            "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT",
            341_706_105,
            0,
        ),
        (
            "5LK3LvspssmG1PL8keWPb7CpPUYpWNjRuNTwqdvqHgMZwk6xrFx25LWWr17UUq98sZqxuVi24h3MQAA9nhqVDu3V",
            "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT",
            -341_706_105,
            388_783,
        ),
        (
            "4rZ9d79oaAAPb6v9VdXJoVhSMHoaVSVoZiTWEkUgpWH4m3Ziph4WSfNByRdRe3Cesj6pu8gPKgUWZbUGSAjbwqfY",
            "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt",
            11_740,
            0,
        ),
        (
            "2vfM2xgKhN5BUnN8WSqnvgjKjoSjmWhodcAM5QVfoX9taxzCAcj4uCQCjv9ZUmkb6CBaoBkqp2B6S31xBbgNHFFu",
            "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt",
            -11_740,
            404_582,
        ),
        (
            "tcrQ1kkc2rPSa1wBXTGGZusRywjGq15a48418bMkBCSvhz6UxspBm15oFtwWNcknZgmze9EGeaawRseLQrPfn7p",
            "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT",
            341_517_636,
            0,
        ),
        (
            "2hM5dDNME3y6Uz7UXzQqkaVtJi7Y6mJKCswyUi4cMMLB4g1tGpSULKHy4Vz3S2h6pY1sYyJDHheo68Hwgvivybfr",
            "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT",
            -341_517_636,
            380_483,
        ),
    ];
    for (sig, mint, token_delta, sol_delta) in rows {
        let body = rpc(
            DEVNET,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["{sig}",{{"encoding":"jsonParsed","commitment":"confirmed","maxSupportedTransactionVersion":0}}]}}"#
            ),
        )?;
        let value: Value = serde_json::from_str(&body).map_err(|_| "solana json")?;
        if !value["result"]["meta"]["err"].is_null() {
            return Err(format!("{sig} has an error"));
        }
        let got_token = delta(&value, mint)?;
        let got_sol = delta(&value, "So11111111111111111111111111111111111111112")?;
        if got_token != token_delta || got_sol != sol_delta {
            return Err(format!("{sig} token={got_token} sol={got_sol}"));
        }
        println!("verified {sig} token={got_token} sol={got_sol}");
    }
    for (txid, tag) in [
        (
            "7e9b83691b8a9498285c8c19f12be1c789c54e215e6c3b668b9a02e47e099f9f",
            "f024f87a2aae8861f34fdde366fad6c59cbb8fe8e287f138eacb273ed77ca115",
        ),
        (
            "8147d5f6d6cab08185a14a180db9dcc3f3c8ede283233fac2d1f4865853c59df",
            "8c4625f83afea982084d383fcbaa92c399a0ca7bf023dd3a0c4868787ab7293a",
        ),
        (
            "a1123b424e8905b5e5ed0282a0420b69a5d91c1d7eb8b8157c03cbb647c2a4fa",
            "47015a26603329eb7227d8b2311f1e8b9b349d1d5d4786181b13220b551aa2f6",
        ),
        (
            "87afebe69be69d5bbf84d1819899781f07ae39593c6e389955f0f6181bf79c10",
            "40b10f1428f474ab43be3e3f9162c56a48a23aba7db7a0aaa41fe3b8603e03d2",
        ),
    ] {
        let body = curl_get(&format!("{SIGNET}/tx/{txid}"))?;
        if !body.contains(&format!("6a20{tag}")) {
            return Err(format!("{txid} is missing its tag"));
        }
        println!("verified signet {txid}");
    }
    for sol_out in RECORDED_SOL_OUT {
        if !clears_ten_percent(u128::from(sol_out), 60_000) {
            return Err("recorded fill no longer clears".into());
        }
    }
    Ok(())
}

fn build(side: &str) -> Result<(), String> {
    let route = RECORDED_ROUTES[0];
    let buy = fetch_pool(route.buy_pool)?;
    let sell = fetch_pool(route.sell_pool)?;
    let sol_back =
        quote_round_trip(u128::from(route.lamports), &buy, &sell).ok_or("quote overflow")?;
    if !clears_ten_percent(sol_back, u128::from(route.lamports) + 10_000) {
        return Err("10% gate held, transaction was not built".into());
    }
    let owner = sol_owner()?;
    let blockhash = latest_blockhash()?;
    let token = quote_token_out(
        u128::from(route.lamports),
        buy.sqrt_price,
        u128::from(buy.fee_rate),
    )
    .ok_or("quote overflow")?;
    let min_token = u64::try_from(buy_floor(token).ok_or("floor")?).map_err(|_| "floor")?;
    let min_sol =
        u64::try_from(ten_percent_floor(u128::from(route.lamports) + 10_000).ok_or("floor")?)
            .map_err(|_| "floor")?;
    let instructions = if side == "buy" {
        buy_instructions(&owner, &buy, route.lamports, min_token, route.sell_pool)
            .map_err(|err| err.0.to_string())?
    } else {
        let amount = std::env::args()
            .nth(2)
            .ok_or("build-sell needs the token amount")?
            .parse::<u64>()
            .map_err(|_| "token amount")?;
        sell_instructions(&owner, &sell, amount, min_sol, route.buy_pool)
            .map_err(|err| err.0.to_string())?
    };
    let message =
        compile_message(&owner, &instructions, &blockhash).map_err(|err| err.0.to_string())?;
    let signature = SolanaSigner::from_seed(sol_secret()?).sign(&message);
    println!("{}", b64(&signed_transaction(&signature, &message)));
    Ok(())
}

fn run() -> Result<(), String> {
    let owner = sol_owner()?;
    let signer = SolanaSigner::from_seed(sol_secret()?);
    let owner_text = b58_encode(&owner);
    match eth_quote(&sepolia_quote_call(50_000_000_000_000, 500).map_err(|err| err.0.to_string())?)
    {
        Ok(quoted) => println!(
            "eth token=usdc quoted={quoted} endpoint=publicnode infura=not-required gate=held reason=one pool is not a 10 percent round trip"
        ),
        Err(err) => println!("eth endpoint=publicnode infura=not-required quote={err}"),
    }
    let start = sol_lamports(&owner_text)?;
    for route in RECORDED_ROUTES {
        let buy = fetch_pool(route.buy_pool)?;
        let sell = fetch_pool(route.sell_pool)?;
        let sol_back =
            quote_round_trip(u128::from(route.lamports), &buy, &sell).ok_or("quote overflow")?;
        let all_in = u128::from(route.lamports) + 10_000;
        if !clears_ten_percent(sol_back, all_in) {
            return Err(format!("{} gate held quote={sol_back}", route.buy_pool));
        }
        let token = quote_token_out(
            u128::from(route.lamports),
            buy.sqrt_price,
            u128::from(buy.fee_rate),
        )
        .ok_or("quote overflow")?;
        let min_token = u64::try_from(buy_floor(token).ok_or("floor")?).map_err(|_| "floor")?;
        let min_sol =
            u64::try_from(ten_percent_floor(all_in).ok_or("floor")?).map_err(|_| "floor")?;
        let before = token_amount(&owner, &buy.mint_b)?;
        let wsol = pubkey("So11111111111111111111111111111111111111112")
            .map_err(|err| err.0.to_string())?;
        let before_sol = sol_lamports(&owner_text)?;
        let before_wsol = token_amount(&owner, &wsol)?;
        let buy_sig = submit(
            &signer,
            &buy_instructions(&owner, &buy, route.lamports, min_token, route.sell_pool)
                .map_err(|err| err.0.to_string())?,
        )?;
        let got = token_amount(&owner, &buy.mint_b)?
            .checked_sub(before)
            .ok_or("buy balance")?;
        if got == 0 {
            return Err(format!("{buy_sig} bought nothing"));
        }
        let sell_sig = submit(
            &signer,
            &sell_instructions(&owner, &sell, got, min_sol, route.buy_pool)
                .map_err(|err| err.0.to_string())?,
        )?;
        let native_net = i128::from(sol_lamports(&owner_text)?) - i128::from(before_sol);
        let wsol_net = i128::from(token_amount(&owner, &wsol)?) - i128::from(before_wsol);
        let net = native_net + wsol_net;
        let signet = settle_tag(&settlement_tag(&buy_sig, &sell_sig))?;
        let gained = u128::try_from(net).unwrap_or(0);
        let cleared = clears_ten_percent(gained, u128::from(route.lamports));
        println!(
            "arb buy={buy_sig} sell={sell_sig} token={got} native={native_net} wsol={wsol_net} net={net} clears={cleared} signet={signet}"
        );
        if !cleared {
            return Err(format!("fill did not clear 10 percent net={net}"));
        }
    }
    let end = sol_lamports(&owner_text)?;
    println!(
        "profit start={start} end={end} net={}",
        i128::from(end) - i128::from(start)
    );
    Ok(())
}

fn sol_lamports(owner: &str) -> Result<u64, String> {
    let body = rpc(
        DEVNET,
        &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["{owner}"]}}"#),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "lamport json")?;
    value["result"]["value"]
        .as_u64()
        .ok_or_else(|| "lamports".into())
}

fn streak() -> Result<(), String> {
    let key = std::env::var("SKYE_INFURA_KEY").unwrap_or_default();
    let infura = lane_infura(&key);
    let stark = stark_height(&key)?;
    let xmr_tip = xmr_height()?;
    println!("lane {infura} starknet={stark} xmr={xmr_tip}");
    let want = std::env::var("SKYE_STREAK")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(3)
        .clamp(1, 6);
    let owner = sol_owner()?;
    let signer = SolanaSigner::from_seed(sol_secret()?);
    let mut streak = 0_u32;
    let mut spins = 0_u32;
    while streak < want {
        spins = spins.saturating_add(1);
        if spins > 8 {
            return Err(format!("streak stopped at {streak}"));
        }
        let mut entropy = latest_blockhash()?.to_vec();
        entropy.extend(spins.to_le_bytes());
        entropy.extend(stark.as_bytes());
        let size = naur_size(&entropy, 30_000, 70_000);
        let mut eligible = Vec::new();
        for (index, route) in RECORDED_ROUTES.iter().enumerate() {
            let buy = fetch_pool(route.buy_pool)?;
            let sell = fetch_pool(route.sell_pool)?;
            let back = quote_round_trip(u128::from(size), &buy, &sell).ok_or("quote overflow")?;
            if clears_ten_percent(back, u128::from(size) + 10_000) {
                eligible.push(index);
            }
        }
        let delay = naur_delay_ms(&entropy, 800);
        if eligible.is_empty() {
            println!("streak hold size={size} delay={delay} reason=gate");
            std::thread::sleep(std::time::Duration::from_millis(delay));
            continue;
        }
        let pick = eligible[naur_index(&entropy, eligible.len())];
        let route = &RECORDED_ROUTES[pick];
        println!("streak pick={pick} size={size} delay={delay}");
        match trade(&signer, &owner, route.buy_pool, route.sell_pool, size) {
            Ok(()) => {
                streak = streak.saturating_add(1);
                println!("STREAK {streak}");
            }
            Err(err) => {
                streak = 0;
                println!("STREAK reset {err}");
            }
        }
        if streak < want {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
    }
    println!("STREAK_TRUE {streak}");
    Ok(())
}

fn lane_infura(key: &str) -> String {
    if dial("mainnet", key).is_ok() {
        return "mainnet=constructed".to_string();
    }
    if key.len() < 16 {
        return "infura=absent mainnet=refused".to_string();
    }
    match infura_call(key, "sepolia.infura.io", "eth_chainId", "[]") {
        Ok(chain) if chain == "0xaa36a7" => "infura=sepolia mainnet=refused".to_string(),
        Ok(other) => format!("infura=unexpected-{other} mainnet=refused"),
        Err(err) => format!("infura={err} mainnet=refused"),
    }
}

fn dial(network: &str, key: &str) -> Result<String, String> {
    match network {
        "sepolia" => Ok(format!("https://sepolia.infura.io/v3/{key}")),
        "starknet-sepolia" => Ok(format!("https://starknet-sepolia.infura.io/v3/{key}")),
        "mainnet" => Err("mainnet dial refused".into()),
        other => Err(format!("unknown network {other}")),
    }
}

fn infura_call(key: &str, host: &str, method: &str, params: &str) -> Result<String, String> {
    let url = format!("https://{host}/v3/{key}");
    let body = curl_json(
        &url,
        &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#),
    )
    .map_err(|err| scrub(key, err))?;
    let clean = scrub(key, body);
    if clean.contains("project ID") || clean.contains("Forbidden") {
        return Err("rejected by project settings".into());
    }
    let value: Value = serde_json::from_str(&clean).map_err(|_| "infura json".to_string())?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(scrub(key, message.to_string()));
    }
    value["result"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "infura result".into())
}

fn stark_height(key: &str) -> Result<String, String> {
    if !key.is_empty()
        && let Ok(height) = infura_call(
            key,
            "starknet-sepolia.infura.io",
            "starknet_blockNumber",
            "[]",
        ) {
            return Ok(format!("infura:{height}"));
        }
    let body = curl_json(
        "https://sepolia.starkscan.co/rpc/v0_10/SN_SEPOLIA",
        r#"{"jsonrpc":"2.0","id":1,"method":"starknet_blockNumber","params":[]}"#,
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "stark json")?;
    let chain = curl_json(
        "https://sepolia.starkscan.co/rpc/v0_10/SN_SEPOLIA",
        r#"{"jsonrpc":"2.0","id":1,"method":"starknet_chainId","params":[]}"#,
    )?;
    if !chain.contains("534e5f5345504f4c4941") {
        return Err("starknet chain was not SN_SEPOLIA".into());
    }
    let height = value["result"].as_u64().ok_or("stark height")?;
    Ok(format!("starkscan:{height}"))
}

fn scrub(secret: &str, text: String) -> String {
    if secret.is_empty() {
        text
    } else {
        text.replace(secret, "[key]")
    }
}

fn settle_only() -> Result<(), String> {
    let buy = std::env::args()
        .nth(2)
        .ok_or("settle needs the buy signature")?;
    let sell = std::env::args()
        .nth(3)
        .ok_or("settle needs the sell signature")?;
    let signet = settle_tag(&settlement_tag(&buy, &sell))?;
    println!("signet={signet}");
    Ok(())
}

fn btc() -> Result<(), String> {
    let core = match adapter_utxo::core_cookie() {
        Ok(path) => format!("cookie={path}"),
        Err(err) => err.0,
    };
    if adapter_utxo::Esplora::network("ethereum").is_ok()
        || adapter_utxo::Esplora::network("solana").is_ok()
    {
        return Err("ethereum or solana was accepted as bitcoin".into());
    }
    let esplora = adapter_utxo::Esplora::network("mainnet").map_err(|err| err.0)?;
    let height = esplora
        .block_height(std::time::Duration::from_secs(20))
        .map_err(|err| err.0)?;
    const ADDRESS: &str = "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk";
    let sats = esplora
        .address_balance(ADDRESS, std::time::Duration::from_secs(20))
        .map_err(|err| err.0)?;
    let fees = curl_get("https://blockstream.info/api/fee-estimates")?;
    let rate = adapter_utxo::Esplora::fee_sat_vb(&fees, "6").map_err(|err| err.0)?;
    let one_tx = rate.saturating_mul(140);
    println!(
        "btc height={height} address={ADDRESS} sats={sats} fee6={rate} one_tx_fee={one_tx} core={core} broadcast=0 reason=a fee-only spend cannot clear 10 percent and this process does not have the key"
    );
    Ok(())
}

struct SwapQuote {
    inbound: String,
    memo: String,
    expected: String,
    min: u64,
    expiry: u64,
    fee_bps: u64,
}

/// Kept value divided by the fee. A 313 bps quote is about 31x, so it does not pass.
fn worth_over_fee(fee_bps: u64) -> Option<u64> {
    if fee_bps == 0 || fee_bps >= 10_000 {
        return None;
    }
    Some((10_000 - fee_bps) / fee_bps)
}

fn fund() -> Result<(), String> {
    let signer = SignetSigner::from_scalar(openssl_scalar("/tmp/vault-keys/bitcoin.pem")?)
        .map_err(|err| err.0.to_string())?;
    if signer.mainnet_address() != "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk" {
        return Err("vault key does not own the funded output".into());
    }
    let own = signer.own_htlc();
    println!("own_htlc={}", own.address);
    let word = match curl_first(&[
        "https://mempool.space/api/blocks/tip/hash",
        "https://blockstream.info/api/blocks/tip/hash",
    ]) {
        Ok(tip) => u64::from_str_radix(tip.get(..8).unwrap_or("0"), 16).unwrap_or(0),
        Err(err) => {
            println!("tip unavailable {err}");
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|clock| clock.as_secs())
                .unwrap_or(1)
        }
    };
    let eth = "0x21f613f5a46c992724a1b98abe05429ec2a1e229";
    let sol = "3ConHTxCtHdzyCEsUJ8Yd6zBMHxWVdXnsz8TTqQwueik";
    let mut routes = [
        ("ETH.ETH", eth),
        ("BASE.ETH", eth),
        ("AVAX.AVAX", eth),
        ("BSC.BNB", eth),
        ("SOL.SOL", sol),
        ("ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48", eth),
        ("BASE.USDC-0X833589FCD6EDB6E08F4C7C32D4F71B54BDA02913", eth),
        ("SOL.USDC-EPJFWDD5AUFQSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", sol),
    ];
    shuffle_routes(&mut routes, word);
    let order: Vec<&str> = routes.iter().map(|(asset, _)| *asset).collect();
    println!("survey order={}", order.join(","));
    let mut cover = 0_u64;
    let mut best: Option<(String, String, SwapQuote)> = None;
    for (asset, dest) in routes {
        match thor_quote(asset, dest, 12_000) {
            Ok(quote) => {
                cover = cover.saturating_add(8);
                let multiple = worth_over_fee(quote.fee_bps).unwrap_or(0);
                let kind = if quote.inbound == FOREIGN_VAULT {
                    "asgard"
                } else {
                    "other"
                };
                println!(
                    "quote {asset} fee_bps={} worth_over_fee={multiple} expected={} inbound_kind={kind}",
                    quote.fee_bps, quote.expected
                );
                let better = best
                    .as_ref()
                    .is_none_or(|(_, _, held)| quote.fee_bps < held.fee_bps);
                if better {
                    best = Some((asset.to_string(), dest.to_string(), quote));
                }
            }
            Err(err) => {
                cover = cover.saturating_add(3);
                println!("skip {asset} {err}");
            }
        }
    }
    println!("coverage={cover} need=47");
    if cover < 47 {
        println!("broadcast=0 reason=survey coverage {cover} is under 47");
        return Ok(());
    }
    let Some((asset, dest, probe)) = best else {
        println!("broadcast=0 reason=no quote parsed");
        return Ok(());
    };
    let Some(multiple) = worth_over_fee(probe.fee_bps) else {
        println!(
            "broadcast=0 reason={asset} fee_bps {} does not cover 47x",
            probe.fee_bps
        );
        return Ok(());
    };
    if multiple < 47 {
        let kind = if probe.inbound == FOREIGN_VAULT {
            "asgard"
        } else {
            "foreign"
        };
        println!(
            "broadcast=0 reason={asset} keeps {multiple}x the fee, need 47x inbound_kind={kind}"
        );
        return Ok(());
    }
    let span = 12_000_u64.saturating_sub(probe.min).max(1);
    let pay = probe.min + (word % span);
    let quote = thor_quote(&asset, &dest, pay)?;
    let sized = worth_over_fee(quote.fee_bps).unwrap_or(0);
    if sized < 47 {
        println!(
            "broadcast=0 reason={asset} sized fee_bps {} keeps {sized}x",
            quote.fee_bps
        );
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    if quote.expiry <= now + 20 {
        return Err("quote expired".into());
    }
    if !inbound_is_ours(&quote.inbound, &own.address) {
        println!(
            "broadcast=0 inbound={} own={} reason=refusing foreign custody",
            quote.inbound, own.address
        );
        return Ok(());
    }
    let program = p2wpkh_program(&quote.inbound).map_err(|err| err.0.to_string())?;
    let body = curl_first(&[
        "https://blockstream.info/api/address/bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk/utxo",
        "https://mempool.space/api/address/bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk/utxo",
    ])?;
    let rows: Value = serde_json::from_str(&body).map_err(|_| "utxo json")?;
    let row = rows
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .max_by_key(|item| item["value"].as_u64().unwrap_or(0))
        })
        .ok_or("no utxo")?;
    let txid = unhex32(row["txid"].as_str().ok_or("txid")?)?;
    let vout = u32::try_from(row["vout"].as_u64().ok_or("vout")?).map_err(|_| "vout")?;
    let sats = row["value"].as_u64().ok_or("value")?;
    let fee = 1_200_u64;
    let raw = signer
        .pay_memo(&txid, vout, sats, &program, pay, fee, quote.memo.as_bytes())
        .map_err(|err| err.0.to_string())?;
    let sent = curl_post_first(
        &hex(&raw),
        &[
            "https://blockstream.info/api/tx",
            "https://mempool.space/api/tx",
        ],
    )?;
    if sent.len() != 64 {
        return Err(format!("mainnet rejected {sent}"));
    }
    println!(
        "fund tx={sent} asset={asset} pay={pay} fee={fee} worth_over_fee={sized} expected={}",
        quote.expected
    );
    Ok(())
}

fn shuffle_routes(routes: &mut [(&str, &str)], mut word: u64) {
    let mut index = routes.len();
    while index > 1 {
        index -= 1;
        word = word.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let pick = (word as usize) % (index + 1);
        routes.swap(index, pick);
    }
}

fn own() -> Result<(), String> {
    let signer = SignetSigner::from_scalar(openssl_scalar("/tmp/vault-keys/bitcoin.pem")?)
        .map_err(|err| err.0.to_string())?;
    if signer.mainnet_address() != "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk" {
        return Err("vault key does not own the funded output".into());
    }
    let htlc = signer.own_htlc();
    if !inbound_is_ours(&htlc.address, &htlc.address) {
        return Err("own hashlock was classified as a foreign vault".into());
    }
    let xmr = stagenet_address(&signer.monero_seed()).map_err(|err| err.0.to_string())?;
    let mainnet = vault_xmr()
        .map(|record| record.address)
        .unwrap_or_else(|_| "unverified".to_string());
    let height = match xmr_height() {
        Ok(tip) => tip.to_string(),
        Err(err) => format!("unavailable {err}"),
    };
    println!(
        "own btc={} hash={} locktime={} xmr_stagenet={xmr} xmr_mainnet={mainnet} xmr_height={height} evm_hash={} rails=btc,evm,sol,xmr broadcast=0 reason=the other leg is not in an escrow this key controls",
        htlc.address,
        hex(&htlc.secret_hash),
        htlc.locktime,
        hex(&htlc.secret_hash)
    );
    Ok(())
}

fn thor_quote(asset: &str, destination: &str, amount: u64) -> Result<SwapQuote, String> {
    let text = thor_text(asset, destination, amount)?;
    let value: Value = serde_json::from_str(&text).map_err(|_| text.clone())?;
    let data = &value["data"];
    Ok(SwapQuote {
        inbound: data["inbound_address"]
            .as_str()
            .ok_or("inbound")?
            .to_string(),
        memo: data["memo"].as_str().ok_or("memo")?.to_string(),
        expected: data["expected_amount_out"]
            .as_str()
            .ok_or("expected")?
            .to_string(),
        min: data["recommended_min_amount_in"]
            .as_str()
            .ok_or("min")?
            .parse()
            .map_err(|_| "min")?,
        expiry: data["expiry"].as_u64().ok_or("expiry")?,
        fee_bps: json_u64(&data["fees"]["total_bps"]).ok_or("fee bps")?,
    })
}

fn thor_text(asset: &str, destination: &str, amount: u64) -> Result<String, String> {
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"quote_swap","arguments":{{"from_asset":"BTC.BTC","to_asset":"{asset}","amount":{amount},"destination":"{destination}"}}}}}}"#
    );
    let raw = curl_post_json("https://mcp.thorchain.org/mcp", &payload)?;
    let data = raw.split("data: ").nth(1).ok_or("thor stream")?;
    let outer: Value = serde_json::from_str(data.trim()).map_err(|_| "thor json")?;
    let text = outer["result"]["content"][0]["text"]
        .as_str()
        .ok_or("thor text")?;
    if outer["result"]["isError"].as_bool().unwrap_or(false) {
        return Err(text.to_string());
    }
    Ok(text.to_string())
}

fn curl_first(urls: &[&str]) -> Result<String, String> {
    let mut last = String::from("no endpoint");
    for url in urls {
        match curl_get(url) {
            Ok(body) if !body.is_empty() && !body.contains("Too Many Requests") => return Ok(body),
            Ok(body) => last = body,
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn curl_post_first(body: &str, urls: &[&str]) -> Result<String, String> {
    let mut last = String::from("no broadcast endpoint");
    for url in urls {
        match curl_post(url, body) {
            Ok(sent) if sent.len() == 64 => return Ok(sent),
            Ok(sent) => last = sent,
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn curl_post_json(url: &str, body: &str) -> Result<String, String> {
    let _permit = pace(url)?;
    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "25",
            "-H",
            "content-type: application/json",
            "-H",
            "accept: application/json, text/event-stream",
            "--data",
            body,
            url,
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn json_u64(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

fn unhex32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err("txid".into());
    }
    let mut out = [0_u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| "txid")?;
    }
    Ok(out)
}

fn pair() -> Result<(), String> {
    let buy = std::env::args().nth(2).ok_or("pair needs the buy pool")?;
    let sell = std::env::args().nth(3).ok_or("pair needs the sell pool")?;
    let lamports = std::env::args()
        .nth(4)
        .ok_or("pair needs lamports")?
        .parse::<u64>()
        .map_err(|_| "lamports")?;
    let owner = sol_owner()?;
    trade(
        &SolanaSigner::from_seed(sol_secret()?),
        &owner,
        &buy,
        &sell,
        lamports,
    )
}

fn trade(
    signer: &SolanaSigner,
    owner: &[u8; 32],
    buy_pool: &str,
    sell_pool: &str,
    lamports: u64,
) -> Result<(), String> {
    let buy = fetch_pool(buy_pool)?;
    let sell = fetch_pool(sell_pool)?;
    let sol_back = quote_round_trip(u128::from(lamports), &buy, &sell).ok_or("quote overflow")?;
    let all_in = u128::from(lamports) + 10_000;
    if !clears_ten_percent(sol_back, all_in) {
        return Err(format!("gate held quote={sol_back}"));
    }
    let token = quote_token_out(
        u128::from(lamports),
        buy.sqrt_price,
        u128::from(buy.fee_rate),
    )
    .ok_or("quote overflow")?;
    let min_token = u64::try_from(buy_floor(token).ok_or("floor")?).map_err(|_| "floor")?;
    let min_sol = u64::try_from(ten_percent_floor(all_in).ok_or("floor")?).map_err(|_| "floor")?;
    let before = token_amount(owner, &buy.mint_b)?;
    let buy_sig = submit(
        signer,
        &buy_instructions(owner, &buy, lamports, min_token, sell_pool)
            .map_err(|err| err.0.to_string())?,
    )?;
    let got = token_amount(owner, &buy.mint_b)?
        .checked_sub(before)
        .ok_or("buy balance")?;
    if got == 0 {
        return Err(format!("{buy_sig} bought nothing"));
    }
    let sell_sig = submit(
        signer,
        &sell_instructions(owner, &sell, got, min_sol, buy_pool)
            .map_err(|err| err.0.to_string())?,
    )?;
    let signet = settle_tag(&settlement_tag(&buy_sig, &sell_sig))?;
    println!("pair buy={buy_sig} sell={sell_sig} token={got} min_sol={min_sol} signet={signet}");
    Ok(())
}

fn usdc() -> Result<(), String> {
    let signer = EvmSigner::from_scalar(openssl_scalar("/tmp/testnets/evm.pem")?)
        .map_err(|err| err.0.to_string())?;
    let from = signer.address();
    if from != "0x86c66c80bebd1b8c425f9a2ec8e80e75dc4aa7e5" {
        return Err(format!("unexpected sepolia account {from}"));
    }
    const WETH: &str = "0xfff9976782d46cc05630d1f6ebab18b2324d6b14";
    const USDC: &str = "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238";
    const ROUTER: &str = "0x3bFA4769FB09eefC5a80d6E87c3B9C650f7Ae48E";
    let amount = 50_000_000_000_000_u128;
    let quoted = eth_quote(&sepolia_quote_call(amount, 500).map_err(|err| err.0.to_string())?)?;
    let min_out = quoted * 90 / 100;
    if min_out == 0 {
        return Err("sepolia quote was zero".into());
    }
    let data = exact_input_single(WETH, USDC, 500, &from, amount, min_out);
    let simulated = eth_call(&from, ROUTER, amount, &data)?;
    if simulated < min_out {
        return Err(format!(
            "router simulation {simulated} is under the floor {min_out}"
        ));
    }
    let estimate = eth_estimate(&from, ROUTER, amount, &data)?;
    let gas = estimate + estimate / 5;
    let price = eth_gas_price()?;
    let nonce = eth_nonce(&from)?;
    let swap = send_evm(
        &signer,
        &Eip1559 {
            chain_id: 11_155_111,
            nonce,
            tip: price,
            max_fee: price.saturating_mul(2),
            gas,
            to: ROUTER,
            value: amount,
            data: &data,
        },
    )?;
    let balance = eth_uint_call(
        USDC,
        &format!("0x70a08231{:0>64}", from.trim_start_matches("0x")),
    )?;
    let signet = settle_tag(&settlement_tag(&swap, "sepolia-usdc"))?;
    println!(
        "usdc swap={swap} quoted={quoted} simulated={simulated} gas={gas} balance={balance} signet={signet}"
    );
    if balance == 0 {
        return Err("swap mined but the USDC balance is still zero".into());
    }
    Ok(())
}

fn engine() -> Result<(), String> {
    const QUOTER: &str = "0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a";
    const ROUTER: &str = "0x2626664c2603336E57B271c5C0b26F421741e481";
    const WETH: &str = "0x4200000000000000000000000000000000000006";
    const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    let signer = EvmSigner::from_scalar(openssl_scalar("/tmp/vault-keys/ethereum.pem")?)
        .map_err(|err| err.0.to_string())?;
    if signer.address() != "0x21f613f5a46c992724a1b98abe05429ec2a1e229" {
        return Err("vault ethereum key does not match the funded address".into());
    }
    let amount = 1_000_000_000_000_000_u128;
    let mut fees = [100_u32, 500, 3_000, 10_000];
    let turn = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|clock| clock.subsec_nanos())
        .unwrap_or(0) as usize
        % fees.len();
    fees.rotate_left(turn);
    let mut best_back = 0_u128;
    let mut best_fee = fees[0];
    let mut best_usdc = 0_u128;
    for fee in fees {
        let usdc = match base_word(QUOTER, &quote_exact_input(WETH, USDC, amount, fee)) {
            Ok(value) => value,
            Err(err) => {
                println!("skip fee={fee} {err}");
                continue;
            }
        };
        let back = base_word(QUOTER, &quote_exact_input(USDC, WETH, usdc, fee))?;
        println!("rail fee={fee} usdc={usdc} eth_back={back}");
        if back > best_back {
            best_back = back;
            best_fee = fee;
            best_usdc = usdc;
        }
    }
    let price = base_quantity("eth_gasPrice")?;
    let gas_wei = price.saturating_mul(250_000);
    let data = exact_input_single(
        WETH,
        USDC,
        best_fee,
        &signer.address(),
        amount,
        best_usdc.saturating_mul(99) / 100,
    );
    if !round_trip_clears(amount, best_back, gas_wei) {
        println!(
            "built bytes={} router={ROUTER} fee={best_fee} usdc={best_usdc} back={best_back} gas_wei={gas_wei} broadcast=0 reason=round trip does not clear 10 percent",
            data.len()
        );
        return Ok(());
    }
    let from = signer.address();
    let nonce = base_quantity_to(
        "eth_getTransactionCount",
        &format!("[\"{from}\",\"latest\"]"),
    )?;
    let raw = signer
        .sign(Eip1559 {
            chain_id: 8_453,
            nonce,
            tip: price,
            max_fee: price.saturating_mul(2),
            gas: 250_000,
            to: ROUTER,
            value: amount,
            data: &data,
        })
        .map_err(|err| err.0.to_string())?;
    let body = rpc(
        "https://base-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x{}"]}}"#,
            hex(&raw)
        ),
    )?;
    let parsed: Value = serde_json::from_str(&body).map_err(|_| "base send")?;
    if let Some(message) = parsed["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let hash = parsed["result"].as_str().ok_or("no base hash")?;
    println!("engine tx={hash} fee={best_fee} usdc={best_usdc} back={best_back}");
    Ok(())
}

fn base_word(to: &str, data: &[u8]) -> Result<u128, String> {
    let body = rpc(
        "https://base-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{to}","data":"0x{}"}},"latest"]}}"#,
            hex(data)
        ),
    )?;
    uint_word(&body)
}

fn base_quantity(method: &str) -> Result<u128, String> {
    base_quantity_to(method, "[]")
}

fn base_quantity_to(method: &str, params: &str) -> Result<u128, String> {
    let body = rpc(
        "https://base-rpc.publicnode.com",
        &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#),
    )?;
    uint_word(&body)
}

fn basis() -> Result<(), String> {
    const BTC_USD: &str = "0x64c911996D3c6aC71f9b455B1E8E7266BcbD848F";
    const QUOTER: &str = "0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a";
    const ROUTER: &str = "0x2626664c2603336E57B271c5C0b26F421741e481";
    const WETH: &str = "0x4200000000000000000000000000000000000006";
    const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    let signer = EvmSigner::from_scalar(openssl_scalar("/tmp/vault-keys/ethereum.pem")?)
        .map_err(|err| err.0.to_string())?;
    let from = signer.address();
    if from != "0x21f613f5a46c992724a1b98abe05429ec2a1e229" {
        return Err("vault ethereum key does not match the funded address".into());
    }
    let balance = base_quantity_to("eth_getBalance", &format!("[\"{from}\",\"latest\"]"))?;
    let spend = balance.saturating_sub(20_000_000_000_000);
    let btc = chainlink_answer(BTC_USD)?;
    let paid = 12_930_u128;
    let target = basis_target_usdc(paid, btc);
    let quoted = base_word(QUOTER, &quote_exact_input(WETH, USDC, spend, 100))?;
    let data = exact_input_single(WETH, USDC, 100, &from, spend, target);
    if !basis_clears(paid, btc, quoted) {
        println!(
            "basis paid_sats={paid} btc_usd_e8={btc} spend_wei={spend} quoted_usdc={quoted} target_usdc={target} built={} router={ROUTER} broadcast=0 reason=exit is under the entry basis plus 10 percent",
            data.len()
        );
        return Ok(());
    }
    let price = base_quantity("eth_gasPrice")?;
    let nonce = base_quantity_to(
        "eth_getTransactionCount",
        &format!("[\"{from}\",\"latest\"]"),
    )?;
    let raw = signer
        .sign(Eip1559 {
            chain_id: 8_453,
            nonce,
            tip: price,
            max_fee: price.saturating_mul(2),
            gas: 250_000,
            to: ROUTER,
            value: spend,
            data: &data,
        })
        .map_err(|err| err.0.to_string())?;
    let body = rpc(
        "https://base-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x{}"]}}"#,
            hex(&raw)
        ),
    )?;
    let parsed: Value = serde_json::from_str(&body).map_err(|_| "base send")?;
    if let Some(message) = parsed["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    println!(
        "basis tx={} quoted_usdc={quoted} target_usdc={target}",
        parsed["result"].as_str().unwrap_or("")
    );
    Ok(())
}

fn chainlink_answer(feed: &str) -> Result<u128, String> {
    let body = rpc(
        "https://base-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{feed}","data":"0xfeaf968c"}},"latest"]}}"#
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "feed json")?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let text = value["result"]
        .as_str()
        .ok_or("feed")?
        .trim_start_matches("0x");
    let word = text.get(64..128).ok_or("feed word")?;
    let answer = u128::from_str_radix(word, 16).map_err(|_| "feed")?;
    if !(100_000_000_000..=50_000_000_000_000).contains(&answer) {
        return Err(format!(
            "btc feed {answer} is outside 1000 to 500000 dollars"
        ));
    }
    Ok(answer)
}

fn sol_main() -> Result<(), String> {
    let signer = SolanaSigner::from_seed(vault_sol_secret()?);
    let owner = signer.public();
    let address = b58_encode(&owner);
    if address != "3ConHTxCtHdzyCEsUJ8Yd6zBMHxWVdXnsz8TTqQwueik" {
        return Err(format!("vault solana key is {address}"));
    }
    let block = blockhash_at(&[MAINNET_SOL, "https://solana-rpc.publicnode.com"])?;
    let memo = cross_arb::Instruction {
        program: pubkey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
            .map_err(|err| err.0.to_string())?,
        accounts: vec![cross_arb::AccountMeta {
            pubkey: owner,
            signer: true,
            writable: false,
        }],
        data: b"skyeray".to_vec(),
    };
    let message = compile_message(&owner, &[memo], &block).map_err(|err| err.0.to_string())?;
    let raw = signed_transaction(&signer.sign(&message), &message);
    let body = rpc_first(
        &[MAINNET_SOL, "https://solana-rpc.publicnode.com"],
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"simulateTransaction","params":["{}",{{"encoding":"base64","sigVerify":true,"commitment":"confirmed"}}]}}"#,
            b64(&raw)
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "simulate json")?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let err = &value["result"]["value"]["err"];
    if !err.is_null() {
        return Err(format!("mainnet simulation {err}"));
    }
    println!(
        "sol cluster=mainnet-beta address={address} blockhash={} bytes={} simulated=ok broadcast=0",
        hex(&block),
        raw.len()
    );
    Ok(())
}

fn blockhash_at(urls: &[&str]) -> Result<[u8; 32], String> {
    let body = rpc_first(
        urls,
        r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#,
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "blockhash json")?;
    let text = value["result"]["value"]["blockhash"]
        .as_str()
        .ok_or("no blockhash")?;
    let bytes = b58_bytes(text)?;
    bytes.try_into().map_err(|_| "blockhash length".into())
}

fn rpc_first(urls: &[&str], body: &str) -> Result<String, String> {
    let mut last = String::from("no solana rpc");
    for url in urls {
        match rpc(url, body) {
            Ok(text) if !text.is_empty() => return Ok(text),
            Ok(_) => last = format!("{url} empty"),
            Err(err) => last = err,
        }
    }
    Err(last)
}

fn vault_sol_secret() -> Result<[u8; 32], String> {
    let der = Command::new("openssl")
        .args([
            "pkey",
            "-in",
            "/tmp/vault-keys/solana.pem",
            "-outform",
            "DER",
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if !der.status.success() || der.stdout.len() < 32 {
        return Err("openssl could not read the vault solana key".into());
    }
    let n = der.stdout.len();
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&der.stdout[n - 32..]);
    Ok(seed)
}

struct XmrRecord {
    address: String,
    spend: [u8; 32],
    view: [u8; 32],
}

fn vault_xmr() -> Result<XmrRecord, String> {
    let text =
        std::fs::read_to_string("/tmp/vault-keys/monero.txt").map_err(|err| err.to_string())?;
    let mut address = String::new();
    let mut spend = None;
    let mut view = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "address" => address = value.to_string(),
            "spend" => spend = Some(parse_hex32(value)?),
            "view" => view = Some(parse_hex32(value)?),
            _ => {}
        }
    }
    let spend = spend.ok_or("xmr spend")?;
    let view = view.ok_or("xmr view")?;
    let built = mainnet_address(&spend, &view).map_err(|err| err.0.to_string())?;
    if built != address {
        return Err(format!("monero builder produced {built}"));
    }
    Ok(XmrRecord {
        address,
        spend,
        view,
    })
}

fn parse_hex32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err("xmr key length".into());
    }
    let mut out = [0_u8; 32];
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < 32 {
        let pair = std::str::from_utf8(&bytes[index * 2..index * 2 + 2]).map_err(|_| "xmr key")?;
        out[index] = u8::from_str_radix(pair, 16).map_err(|_| "xmr key")?;
        index += 1;
    }
    Ok(out)
}

fn reference_spot_sats() -> Result<u64, String> {
    let raw = curl_get(
        "https://api.coingecko.com/api/v3/simple/price?ids=monero,bitcoin&vs_currencies=usd",
    )?;
    let value: Value = serde_json::from_str(&raw).map_err(|_| "spot")?;
    let xmr_cents = usd_cents(value["monero"]["usd"].as_f64().ok_or("xmr usd")?)?;
    let btc_usd = usd_whole(value["bitcoin"]["usd"].as_f64().ok_or("btc usd")?)?;
    spot_sats(xmr_cents, btc_usd).map_err(|err| err.0.to_string())
}

fn collection_state(id: &str) -> String {
    let body = format!(
        "{{\"filter\":{{\"timeType\":\"24h\",\"collections\":[\"{id}\"]}},\"start\":0,\"limit\":1}}"
    );
    let Ok(raw) = curl_post_json(
        "https://open-api.unisat.io/v3/market/collection/auction/collection_statistic_list",
        &body,
    ) else {
        return "unreachable".to_string();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return "unparsed".to_string();
    };
    let total = value["data"]["total"].as_u64().unwrap_or(0);
    if total == 0 {
        "absent".to_string()
    } else {
        format!("listed={total}")
    }
}

fn offer() -> Result<(), String> {
    const ADDRESS: &str = "bc1q29mueh0sa86l8hml9uuv6rr5etjrc9cuq9kjlk";
    let address_body = curl_get(&format!("https://mempool.emzy.de/api/address/{ADDRESS}"))?;
    let balance = adapter_utxo::Esplora::confirmed_sats(&address_body).map_err(|err| err.0)?;
    let fees = curl_get("https://mempool.emzy.de/api/fee-estimates")?;
    let rate = adapter_utxo::Esplora::fee_sat_vb(&fees, "6").map_err(|err| err.0)?;
    let reserve = rate.saturating_mul(140);
    let pay = balance.saturating_sub(reserve);
    if pay == 0 {
        return Err(format!(
            "balance {balance} does not cover a {reserve} sat miner fee"
        ));
    }
    let spot_px = reference_spot_sats()?;
    let rate = cost_sats(spot_px, 800);
    let book = bisq_xmr_btc(&curl_get(
        "https://markets.bisq.network/api/offers?market=xmr_btc",
    )?)
    .map_err(|err| err.0.to_string())?;
    let lot = flat_offer(pay, rate).map_err(|err| err.0.to_string())?;
    let record = vault_xmr()?;
    let xmr = mainnet_address(&record.spend, &record.view).map_err(|err| err.0.to_string())?;
    let better = premium_bps(proceeds_sats(book.bid_sats, 115), spot_px);
    let collection = collection_state("collection_f8c4d03a-bf8f-4d52-8d5f-aabfa18c577e");
    let done = tape(&curl_get(
        "https://markets.bisq.network/api/trades?market=xmr_btc",
    )?)
    .map_err(|err| err.0.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let age_h = now.saturating_sub(done.newest_s) / 3600;
    println!(
        "offer pay_sats={} receive_atomic={} rate_sats={rate} markup_bps=800 btc={ADDRESS} xmr={xmr} balance={balance} miner_reserve={reserve} versus_bisq_taker_bps={better} buyer_bid_sats={} tape_median_sats={} repeats={}/{} methods=block_chains:{}+instant:{} last_fill_h={age_h} collection={collection} answer=yes_or_no broadcast=0",
        lot.pay_sats,
        lot.receive_atomic,
        book.bid_sats,
        done.median_sats,
        done.repeats,
        done.fills,
        done.block_chains,
        done.instant
    );
    Ok(())
}

fn p2p() -> Result<(), String> {
    let book = bisq_xmr_btc(&curl_get(
        "https://markets.bisq.network/api/offers?market=xmr_btc",
    )?)
    .map_err(|err| err.0.to_string())?;
    let spot_body = curl_get(
        "https://api.coingecko.com/api/v3/simple/price?ids=monero,bitcoin&vs_currencies=usd",
    )?;
    let spot: Value = serde_json::from_str(&spot_body).map_err(|_| "spot json")?;
    let xmr_cents = usd_cents(spot["monero"]["usd"].as_f64().ok_or("xmr usd")?)?;
    let btc_usd = usd_whole(spot["bitcoin"]["usd"].as_f64().ok_or("btc usd")?)?;
    let spot_px = spot_sats(xmr_cents, btc_usd).map_err(|err| err.0.to_string())?;
    let cost = cost_sats(book.ask_sats, 115);
    let discount = discount_bps(spot_px, cost);
    let join = premium_bps(spot_px, proceeds_sats(book.bid_sats, 15));
    let round = maker_round_bps(spot_px);
    let record = vault_xmr()?;
    let (spend_pub, view_pub) = public_keys(&record.spend, &record.view);
    let digest =
        sha2::Sha256::digest(format!("bisq-{}-{}", book.ask_sats, book.ask_min_atomic).as_bytes());
    let mut secret = [0_u8; 32];
    secret.copy_from_slice(&digest);
    let (tx_pub, once) =
        one_time_output(&view_pub, &spend_pub, &secret).map_err(|err| err.0.to_string())?;
    let reason = if join > 0 {
        "a maker sell at the live bid clears spot after the 0.15 percent fee, and no xmr input is scanned"
    } else if discount >= 1_000 {
        "price clears but the bitcoin deposit still belongs to Bisq"
    } else {
        "ask is above spot after the 1.15 percent taker fee"
    };
    println!(
        "p2p venue=bisq pair=xmr_btc bids={} asks={} bid_sats={} ask_sats={} spot_sats={spot_px} taker_buy_bps={discount} maker_join_bps={join} maker_round_bps={round} xmr_atomic={} tx_pub={} one_time={} clsag={} haveno={} broadcast=0 reason={reason}",
        book.bids,
        book.asks,
        book.bid_sats,
        book.ask_sats,
        book.ask_min_atomic,
        hex(&tx_pub),
        hex(&once),
        clsag_probe()?,
        haveno_book()
    );
    Ok(())
}

fn usd_cents(value: f64) -> Result<u64, String> {
    if !value.is_finite() || value <= 0.0 || value > 1_000_000.0 {
        return Err("usd".into());
    }
    Ok((value * 100.0).round() as u64)
}

fn usd_whole(value: f64) -> Result<u64, String> {
    if !value.is_finite() || value < 1.0 || value > 10_000_000.0 {
        return Err("btc usd".into());
    }
    Ok(value.round() as u64)
}

fn haveno_book() -> String {
    let Ok(body) = curl_get("https://api.monerometrics.net/haveno/book") else {
        return "unavailable".to_string();
    };
    let Ok(value) = serde_json::from_str::<Value>(&body) else {
        return "unparsed".to_string();
    };
    let bids = value["bids"].as_array().map(Vec::len).unwrap_or(0);
    let asks = value["asks"].as_array().map(Vec::len).unwrap_or(0);
    let halt = value["halt_notice"]
        .as_str()
        .unwrap_or("")
        .contains("exploit");
    format!("bids={bids} asks={asks} halt={halt}")
}

fn xmr() -> Result<(), String> {
    let record = vault_xmr()?;
    let (spend_pub, view_pub) = public_keys(&record.spend, &record.view);
    let digest = sha2::Sha256::digest(record.address.as_bytes());
    let mut secret = [0_u8; 32];
    secret.copy_from_slice(&digest);
    let (tx_pub, once) =
        one_time_output(&view_pub, &spend_pub, &secret).map_err(|err| err.0.to_string())?;
    let height = match xmr_main_height() {
        Ok(tip) => tip.to_string(),
        Err(err) => format!("unavailable {err}"),
    };
    println!(
        "xmr net=mainnet address={} height={height} tx_pub={} one_time={} clsag={} broadcast=0 reason=output key is built and no input ring has been scanned",
        record.address,
        hex(&tx_pub),
        hex(&once),
        clsag_probe()?
    );
    Ok(())
}

fn clsag_probe() -> Result<&'static str, String> {
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;
    let point = |scalar: Scalar| (&scalar * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let spend = Scalar::from(11_u64);
    let blind = Scalar::from(5_u64);
    let keys = [
        point(Scalar::from(2_u64)),
        point(spend),
        point(Scalar::from(3_u64)),
    ];
    let commits = [
        point(Scalar::from(7_u64)),
        point(blind),
        point(Scalar::from(9_u64)),
    ];
    let offset = EdwardsPoint::identity().compress().to_bytes();
    let message = [4_u8; 32];
    let seed = [8_u8; 32];
    let spend_b = spend.to_bytes();
    let blind_b = blind.to_bytes();
    let sig = clsag_sign(ClsagJob {
        message: &message,
        spend: &spend_b,
        blind: &blind_b,
        real: 1,
        keys: &keys,
        commits: &commits,
        offset: &offset,
        seed: &seed,
    })
    .map_err(|err| err.0.to_string())?;
    if clsag_verify(&message, &sig, &keys, &commits, &offset).map_err(|err| err.0.to_string())? {
        Ok("verified")
    } else {
        Err("clsag round did not close".into())
    }
}

fn xmr_main_height() -> Result<u64, String> {
    let urls = [
        "https://node.monero.love/json_rpc",
        "http://node0.eu.monero.love:18089/json_rpc",
    ];
    let mut last = String::from("no monero node");
    for url in urls {
        let body = match curl_post(url, r#"{"jsonrpc":"2.0","id":"0","method":"get_info"}"#) {
            Ok(body) => body,
            Err(err) => {
                last = err;
                continue;
            }
        };
        let value: Value = serde_json::from_str(&body).map_err(|_| "xmr json")?;
        let net = value["result"]["nettype"].as_str().unwrap_or("");
        if net != "mainnet" {
            last = format!("{url} nettype {net}");
            continue;
        }
        return value["result"]["height"]
            .as_u64()
            .ok_or("xmr height".into());
    }
    Err(last)
}

fn xmr_height() -> Result<u64, String> {
    let body = curl_post(
        "http://stagenet.xmr-tw.org:38081/json_rpc",
        r#"{"jsonrpc":"2.0","id":"0","method":"get_info"}"#,
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "xmr json")?;
    let height = value["result"]["height"].as_u64().ok_or("xmr height")?;
    let net = value["result"]["nettype"].as_str().unwrap_or("");
    if net != "stagenet" {
        return Err(format!("refusing monero nettype {net}"));
    }
    Ok(height)
}

fn send_evm(signer: &EvmSigner, tx: &Eip1559<'_>) -> Result<String, String> {
    let raw = signer
        .sign(Eip1559 {
            chain_id: tx.chain_id,
            nonce: tx.nonce,
            tip: tx.tip,
            max_fee: tx.max_fee,
            gas: tx.gas,
            to: tx.to,
            value: tx.value,
            data: tx.data,
        })
        .map_err(|err| err.0.to_string())?;
    let body = rpc(
        "https://ethereum-sepolia-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x{}"]}}"#,
            hex(&raw)
        ),
    )?;
    let parsed: Value = serde_json::from_str(&body).map_err(|_| "eth send json")?;
    if let Some(message) = parsed["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let hash = parsed["result"].as_str().ok_or("no eth hash")?.to_string();
    for _ in 0..25 {
        let receipt = rpc(
            "https://ethereum-sepolia-rpc.publicnode.com",
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["{hash}"]}}"#
            ),
        )?;
        let value: Value = serde_json::from_str(&receipt).map_err(|_| "receipt json")?;
        if value["result"].is_null() {
            std::thread::sleep(std::time::Duration::from_millis(800));
            continue;
        }
        if value["result"]["status"].as_str() != Some("0x1") {
            return Err(format!("{hash} reverted"));
        }
        return Ok(hash);
    }
    Err(format!("{hash} was not mined"))
}

fn eth_nonce(address: &str) -> Result<u128, String> {
    let body = rpc(
        "https://ethereum-sepolia-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionCount","params":["{address}","latest"]}}"#
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "nonce json")?;
    let text = value["result"].as_str().ok_or("nonce")?;
    u128::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|_| "nonce".into())
}

fn eth_call(from: &str, to: &str, value: u128, data: &[u8]) -> Result<u128, String> {
    let body = eth_method("eth_call", from, to, value, data, true)?;
    uint_word(&body)
}

fn eth_estimate(from: &str, to: &str, value: u128, data: &[u8]) -> Result<u128, String> {
    let body = eth_method("eth_estimateGas", from, to, value, data, false)?;
    uint_word(&body)
}

fn eth_gas_price() -> Result<u128, String> {
    let body = rpc(
        "https://ethereum-sepolia-rpc.publicnode.com",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_gasPrice","params":[]}"#,
    )?;
    uint_word(&body)
}

fn eth_method(
    method: &str,
    from: &str,
    to: &str,
    value: u128,
    data: &[u8],
    at_latest: bool,
) -> Result<String, String> {
    let call = format!(
        r#"{{"from":"{from}","to":"{to}","value":"0x{value:x}","data":"0x{}"}}"#,
        hex(data)
    );
    let params = if at_latest {
        format!("[{call},\"latest\"]")
    } else {
        format!("[{call}]")
    };
    rpc(
        "https://ethereum-sepolia-rpc.publicnode.com",
        &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#),
    )
}

fn uint_word(body: &str) -> Result<u128, String> {
    let value: Value = serde_json::from_str(body).map_err(|_| "eth json")?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let text = value["result"].as_str().ok_or("eth result")?;
    let word = text.trim_start_matches("0x");
    let first = word.get(..64).unwrap_or(word);
    if first.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(first, 16).map_err(|_| "eth word".into())
}

fn eth_quote(data: &str) -> Result<u128, String> {
    eth_uint_call("0xEd1f6473345F45b75F8179591dd5bA1888cf2FB3", data)
}

fn eth_uint_call(to: &str, data: &str) -> Result<u128, String> {
    let body = rpc(
        "https://ethereum-sepolia-rpc.publicnode.com",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{to}","data":"{data}"}},"latest"]}}"#
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "call json")?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let text = value["result"].as_str().ok_or("call")?;
    let word = text.trim_start_matches("0x");
    let first = word.get(..64).unwrap_or(word);
    if first.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(first, 16).map_err(|_| "call word".into())
}

fn submit(
    signer: &SolanaSigner,
    instructions: &[cross_arb::Instruction],
) -> Result<String, String> {
    let blockhash = latest_blockhash()?;
    let message = compile_message(&signer.public(), instructions, &blockhash)
        .map_err(|err| err.0.to_string())?;
    let signature = signer.sign(&message);
    let packet = signed_transaction(&signature, &message);
    let body = rpc(
        DEVNET,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"sendTransaction","params":["{}",{{"encoding":"base64"}}]}}"#,
            b64(&packet)
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "send json")?;
    if let Some(message) = value["error"]["message"].as_str() {
        return Err(message.to_string());
    }
    let sig = value["result"].as_str().ok_or("no signature")?.to_string();
    if sig != b58_encode(&signature) {
        return Err(format!(
            "rpc signature {sig} did not match the local signature"
        ));
    }
    for _ in 0..20 {
        let status = rpc(
            DEVNET,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["{sig}",{{"commitment":"confirmed","maxSupportedTransactionVersion":0}}]}}"#
            ),
        )?;
        let parsed: Value = serde_json::from_str(&status).map_err(|_| "status json")?;
        if parsed["result"].is_null() {
            std::thread::sleep(std::time::Duration::from_millis(800));
            continue;
        }
        if !parsed["result"]["meta"]["err"].is_null() {
            return Err(format!("{sig} failed on chain"));
        }
        return Ok(sig);
    }
    Err(format!("{sig} was not confirmed"))
}

fn token_amount(owner: &[u8; 32], mint: &[u8; 32]) -> Result<u64, String> {
    let ata = cross_arb::associated_token_address(owner, mint).map_err(|err| err.0.to_string())?;
    let body = rpc(
        DEVNET,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getTokenAccountBalance","params":["{}"]}}"#,
            b58_encode(&ata)
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "balance json")?;
    if value["result"].is_null() {
        return Ok(0);
    }
    value["result"]["value"]["amount"]
        .as_str()
        .unwrap_or("0")
        .parse()
        .map_err(|_| "amount".into())
}

fn settle_tag(tag: &[u8; 32]) -> Result<String, String> {
    let signer = signet_signer()?;
    let dest = signet_dest()?;
    if signer.address() == dest.0 {
        return Err("signet destination is the sender".into());
    }
    let utxos = curl_get(&format!("{SIGNET}/address/{}/utxo", signer.address()))?;
    let value: Value = serde_json::from_str(&utxos).map_err(|_| "utxo json")?;
    let rows = value.as_array().ok_or("utxo list")?;
    let mut chosen: Option<(String, u64, u64)> = None;
    for row in rows {
        let amount = row["value"].as_u64().unwrap_or(0);
        let confirmed = row["status"]["confirmed"].as_bool().unwrap_or(false);
        if amount <= 1_046 {
            continue;
        }
        let txid = row["txid"].as_str().unwrap_or("");
        let vout = row["vout"].as_u64().unwrap_or(0);
        let small = (2_000..=20_000).contains(&amount);
        if chosen.is_none() || (small && confirmed) {
            chosen = Some((txid.to_string(), vout, amount));
            if small && confirmed {
                break;
            }
        }
    }
    let (txid, vout, amount) = chosen.ok_or("no signet utxo")?;
    let txid_bytes = hex_decode(&txid)?;
    let txid_bytes: [u8; 32] = txid_bytes.try_into().map_err(|_| "txid")?;
    let raw = signer
        .settle(
            &txid_bytes,
            u32::try_from(vout).map_err(|_| "vout")?,
            amount,
            &dest.1,
            tag,
        )
        .map_err(|err| err.0.to_string())?;
    let sent = curl_post(&format!("{SIGNET}/tx"), &hex(&raw))?;
    if sent.len() != 64 {
        return Err(format!("signet rejected {sent}"));
    }
    let tag_hex = hex(tag);
    let mut seen = false;
    for _ in 0..8 {
        let tx = curl_get(&format!("{SIGNET}/tx/{sent}")).unwrap_or_default();
        let list =
            curl_get(&format!("{SIGNET}/address/{}/txs", signer.address())).unwrap_or_default();
        if tx.contains(&tag_hex) || list.contains(&tag_hex) {
            seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    if !seen {
        return Err(format!("signet {sent} did not show its tag"));
    }
    Ok(sent)
}

fn signet_signer() -> Result<SignetSigner, String> {
    let path =
        std::env::var("SKYE_BTC_KEY").unwrap_or_else(|_| "/tmp/testnets/btc.pem".to_string());
    SignetSigner::from_scalar(openssl_scalar(&path)?).map_err(|err| err.0.to_string())
}

fn signet_dest() -> Result<(String, [u8; 20]), String> {
    let path =
        std::env::var("SKYE_BTC_DEST").unwrap_or_else(|_| "/tmp/testnets/legs/btc.pem".to_string());
    let signer =
        SignetSigner::from_scalar(openssl_scalar(&path)?).map_err(|err| err.0.to_string())?;
    Ok((signer.address(), signer.program()))
}

fn openssl_scalar(path: &str) -> Result<[u8; 32], String> {
    let der = Command::new("openssl")
        .args(["pkey", "-in", path, "-outform", "DER"])
        .output()
        .map_err(|err| err.to_string())?;
    if !der.status.success() {
        return Err(format!("openssl {path}"));
    }
    let at = der
        .stdout
        .windows(2)
        .position(|window| window == [0x04, 0x20])
        .ok_or("no scalar")?;
    let bytes = der.stdout.get(at + 2..at + 34).ok_or("scalar truncated")?;
    bytes.try_into().map_err(|_| "scalar".into())
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex".into());
    }
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let pair = std::str::from_utf8(&bytes[index..index + 2]).map_err(|_| "hex")?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| "hex")?);
        index += 2;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0xf)] as char);
    }
    out
}

fn curl_post(url: &str, body: &str) -> Result<String, String> {
    let _permit = pace(url)?;
    curl([
        "-sS",
        "--max-time",
        "25",
        "-H",
        "content-type: text/plain",
        "--data-binary",
        body,
        url,
    ])
}

fn curl_json(url: &str, body: &str) -> Result<String, String> {
    let _permit = pace(url)?;
    curl([
        "-sS",
        "--max-time",
        "25",
        "-H",
        "content-type: application/json",
        "--data-binary",
        body,
        url,
    ])
}

fn fetch_pool(address: &str) -> Result<cross_arb::Pool, String> {
    let body = rpc(
        DEVNET,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{address}",{{"encoding":"base64"}}]}}"#
        ),
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "account json")?;
    let data = value["result"]["value"]["data"][0]
        .as_str()
        .ok_or("no account data")?;
    let raw = b64_decode(data)?;
    let address = pubkey(address).map_err(|err| err.0.to_string())?;
    decode_pool(address, &raw).map_err(|err| err.0.to_string())
}

fn latest_blockhash() -> Result<[u8; 32], String> {
    let body = rpc(
        DEVNET,
        r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#,
    )?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "blockhash json")?;
    let text = value["result"]["value"]["blockhash"]
        .as_str()
        .ok_or("no blockhash")?;
    let bytes = b58_bytes(text)?;
    bytes.try_into().map_err(|_| "blockhash length".into())
}

fn delta(value: &Value, mint: &str) -> Result<i128, String> {
    let owner = "yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz";
    let pre = amount_of(&value["result"]["meta"]["preTokenBalances"], owner, mint)?;
    let post = amount_of(&value["result"]["meta"]["postTokenBalances"], owner, mint)?;
    Ok(post - pre)
}

fn amount_of(rows: &Value, owner: &str, mint: &str) -> Result<i128, String> {
    let Some(list) = rows.as_array() else {
        return Ok(0);
    };
    for row in list {
        if row["owner"].as_str() == Some(owner) && row["mint"].as_str() == Some(mint) {
            let text = row["uiTokenAmount"]["amount"].as_str().unwrap_or("0");
            return text.parse().map_err(|_| "amount".into());
        }
    }
    Ok(0)
}

fn sol_owner() -> Result<[u8; 32], String> {
    let public = SolanaSigner::from_seed(sol_secret()?).public();
    if b58_encode(&public) != "yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz" {
        return Err("devnet key does not match the funded account".into());
    }
    Ok(public)
}

fn sol_secret() -> Result<[u8; 32], String> {
    let path =
        std::env::var("SKYE_SOL_KEY").unwrap_or_else(|_| "/tmp/testnets/solana.pem".to_string());
    let der = Command::new("openssl")
        .args(["pkey", "-in", &path, "-outform", "DER"])
        .output()
        .map_err(|err| err.to_string())?;
    if !der.status.success() || der.stdout.len() < 32 {
        return Err("openssl could not read the solana key".into());
    }
    let n = der.stdout.len();
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&der.stdout[n - 32..]);
    Ok(seed)
}

fn rpc(url: &str, body: &str) -> Result<String, String> {
    let _permit = pace(url)?;
    curl([
        "-sS",
        "--max-time",
        "25",
        "-H",
        "content-type: application/json",
        "-d",
        body,
        url,
    ])
}

fn curl_get(url: &str) -> Result<String, String> {
    let _permit = pace(url)?;
    curl(["-sS", "--max-time", "25", url])
}

fn pace(url: &str) -> Result<adapter_gather::Permit, String> {
    let host = adapter_gather::host_key(url).ok_or_else(|| "refused host".to_string())?;
    adapter_gather::admit(host).map_err(|err| err.to_string())
}

fn curl(args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>) -> Result<String, String> {
    let out = Command::new("curl")
        .args(args)
        .output()
        .map_err(|err| err.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn b58_bytes(text: &str) -> Result<Vec<u8>, String> {
    pubkey(text)
        .map(|bytes| bytes.to_vec())
        .map_err(|err| err.0.to_string())
}

fn b64(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let n = (u32::from(bytes[index]) << 16)
            | (u32::from(bytes[index + 1]) << 8)
            | u32::from(bytes[index + 2]);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push(ALPHA[(n & 63) as usize] as char);
        index += 3;
    }
    if bytes.len() - index == 1 {
        let n = u32::from(bytes[index]) << 16;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if bytes.len() - index == 2 {
        let n = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = text.bytes().filter(|byte| *byte != b'=').collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index + 4 <= clean.len() {
        let values = [
            ALPHA
                .iter()
                .position(|item| *item == clean[index])
                .ok_or("base64")?,
            ALPHA
                .iter()
                .position(|item| *item == clean[index + 1])
                .ok_or("base64")?,
            ALPHA
                .iter()
                .position(|item| *item == clean[index + 2])
                .ok_or("base64")?,
            ALPHA
                .iter()
                .position(|item| *item == clean[index + 3])
                .ok_or("base64")?,
        ];
        let n = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        index += 4;
    }
    if clean.len() - index == 2 {
        let a = ALPHA
            .iter()
            .position(|item| *item == clean[index])
            .ok_or("base64")?;
        let b = ALPHA
            .iter()
            .position(|item| *item == clean[index + 1])
            .ok_or("base64")?;
        out.push(((a << 2) | (b >> 4)) as u8);
    } else if clean.len() - index == 3 {
        let a = ALPHA
            .iter()
            .position(|item| *item == clean[index])
            .ok_or("base64")?;
        let b = ALPHA
            .iter()
            .position(|item| *item == clean[index + 1])
            .ok_or("base64")?;
        let c = ALPHA
            .iter()
            .position(|item| *item == clean[index + 2])
            .ok_or("base64")?;
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b & 0xf) << 4) | (c >> 2)) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod decide {
    use super::worth_over_fee;

    #[test]
    fn three_hundred_bps_is_not_forty_seven_times() {
        assert_eq!(worth_over_fee(313), Some(30));
        assert!(worth_over_fee(313).is_some_and(|multiple| multiple < 47));
        assert!(worth_over_fee(200).is_some_and(|multiple| multiple >= 47));
    }
}

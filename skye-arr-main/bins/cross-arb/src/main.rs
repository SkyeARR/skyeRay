//! Operator entry for the Whirlpool arb.
//!
//! `quote` reads the two recorded pools and applies the 10% gate.
//! `verify` re-reads the four devnet signatures and the two signet tags.
//! `build-buy` and `build-sell` print a signed transaction only when the gate
//! has already cleared. They do not choose a new spread.

use std::process::Command;

use ed25519_dalek::Signer;
use serde_json::Value;

use cross_arb::{
    b58_encode, buy_instructions, clears_ten_percent, compile_message, decode_pool, pubkey,
    quote_round_trip, sell_instructions, signed_transaction, RECORDED_ROUTES, RECORDED_SOL_OUT,
};

const DEVNET: &str = "https://api.devnet.solana.com";
const SIGNET: &str = "https://blockstream.info/signet/api";

fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "quote".to_string());
    let result = match command.as_str() {
        "quote" => quote(),
        "verify" => verify(),
        "build-buy" => build("buy"),
        "build-sell" => build("sell"),
        _ => Err("use quote, verify, build-buy, or build-sell".into()),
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
        let sol_back = quote_round_trip(u128::from(route.lamports), &buy, &sell)
            .ok_or("quote overflow")?;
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
        ("5StxMFd1UYs8iRjQvrmjaq2cyoZqHWs272pA4RvzsE7YxV6fgBDqkReiZi8Wp3oBv8he2ajG5xvFaXZAteMd6W8H", "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt", 11_742_i128, 0_i128),
        ("2o294zw8UjrcGdey7Zkp71opU7ywmB4cYA87h16SDdDyAu8UHSt9y5Pf7f2hbbetppRraQKQSkwMACuCWfYPoNvU", "78hXj4xEaJAFkBkU4soXWLk2gXUtttVJBVPvoNm3jMJt", -11_742, 405_958),
        ("4t2S2ok2yZCkkstnAZFQjVZXegmVSnY2G2RTSGi7Xba4YZYgWbgoGgsMQkUmejBvfHKQTwyAGWjiNMUQxZw7nA5r", "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT", 341_706_105, 0),
        ("5LK3LvspssmG1PL8keWPb7CpPUYpWNjRuNTwqdvqHgMZwk6xrFx25LWWr17UUq98sZqxuVi24h3MQAA9nhqVDu3V", "ELuta3bqKcG1csU3Ag8Fo3KHm4f3Fr3h1x5TUGojKNkT", -341_706_105, 388_783),
    ];
    for (sig, mint, token_delta, sol_delta) in rows {
        let body = rpc(DEVNET, &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["{sig}",{{"encoding":"jsonParsed","commitment":"confirmed","maxSupportedTransactionVersion":0}}]}}"#
        ))?;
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
        ("7e9b83691b8a9498285c8c19f12be1c789c54e215e6c3b668b9a02e47e099f9f", "f024f87a2aae8861f34fdde366fad6c59cbb8fe8e287f138eacb273ed77ca115"),
        ("8147d5f6d6cab08185a14a180db9dcc3f3c8ede283233fac2d1f4865853c59df", "8c4625f83afea982084d383fcbaa92c399a0ca7bf023dd3a0c4868787ab7293a"),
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
    let sol_back = quote_round_trip(u128::from(route.lamports), &buy, &sell).ok_or("quote overflow")?;
    if !clears_ten_percent(sol_back, u128::from(route.lamports) + 10_000) {
        return Err("10% gate held, transaction was not built".into());
    }
    let owner = sol_owner()?;
    let blockhash = latest_blockhash()?;
    let instructions = if side == "buy" {
        buy_instructions(&owner, &buy, route.lamports, route.sell_pool).map_err(|err| err.0.to_string())?
    } else {
        let amount = std::env::args().nth(2).ok_or("build-sell needs the token amount")?.parse::<u64>().map_err(|_| "token amount")?;
        sell_instructions(&owner, &sell, amount, route.buy_pool).map_err(|err| err.0.to_string())?
    };
    let message = compile_message(&owner, &instructions, &blockhash).map_err(|err| err.0.to_string())?;
    let secret = sol_secret()?;
    let signature = ed25519_dalek::SigningKey::from_bytes(&secret).sign(&message).to_bytes();
    println!("{}", b64(&signed_transaction(&signature, &message)));
    Ok(())
}

fn fetch_pool(address: &str) -> Result<cross_arb::Pool, String> {
    let body = rpc(DEVNET, &format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{address}",{{"encoding":"base64"}}]}}"#
    ))?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "account json")?;
    let data = value["result"]["value"]["data"][0].as_str().ok_or("no account data")?;
    let raw = b64_decode(data)?;
    let address = pubkey(address).map_err(|err| err.0.to_string())?;
    decode_pool(address, &raw).map_err(|err| err.0.to_string())
}

fn latest_blockhash() -> Result<[u8; 32], String> {
    let body = rpc(DEVNET, r#"{"jsonrpc":"2.0","id":1,"method":"getLatestBlockhash","params":[{"commitment":"confirmed"}]}"#)?;
    let value: Value = serde_json::from_str(&body).map_err(|_| "blockhash json")?;
    let text = value["result"]["value"]["blockhash"].as_str().ok_or("no blockhash")?;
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
    let secret = sol_secret()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&secret);
    let public = key.verifying_key().to_bytes();
    if b58_encode(&public) != "yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz" {
        return Err("devnet key does not match the funded account".into());
    }
    Ok(public)
}

fn sol_secret() -> Result<[u8; 32], String> {
    let path = std::env::var("SKYE_SOL_KEY").unwrap_or_else(|_| "/tmp/testnets/solana.pem".to_string());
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
    curl(["-sS", "--max-time", "25", "-H", "content-type: application/json", "-d", body, url])
}

fn curl_get(url: &str) -> Result<String, String> {
    curl(["-sS", "--max-time", "25", url])
}

fn curl(args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>) -> Result<String, String> {
    let out = Command::new("curl").args(args).output().map_err(|err| err.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn b58_bytes(text: &str) -> Result<Vec<u8>, String> {
    pubkey(text).map(|bytes| bytes.to_vec()).map_err(|err| err.0.to_string())
}

fn b64(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let n = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8) | u32::from(bytes[index + 2]);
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
            ALPHA.iter().position(|item| *item == clean[index]).ok_or("base64")?,
            ALPHA.iter().position(|item| *item == clean[index + 1]).ok_or("base64")?,
            ALPHA.iter().position(|item| *item == clean[index + 2]).ok_or("base64")?,
            ALPHA.iter().position(|item| *item == clean[index + 3]).ok_or("base64")?,
        ];
        let n = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        index += 4;
    }
    if clean.len() - index == 2 {
        let a = ALPHA.iter().position(|item| *item == clean[index]).ok_or("base64")?;
        let b = ALPHA.iter().position(|item| *item == clean[index + 1]).ok_or("base64")?;
        out.push(((a << 2) | (b >> 4)) as u8);
    } else if clean.len() - index == 3 {
        let a = ALPHA.iter().position(|item| *item == clean[index]).ok_or("base64")?;
        let b = ALPHA.iter().position(|item| *item == clean[index + 1]).ok_or("base64")?;
        let c = ALPHA.iter().position(|item| *item == clean[index + 2]).ok_or("base64")?;
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b & 0xf) << 4) | (c >> 2)) as u8);
    }
    Ok(out)
}

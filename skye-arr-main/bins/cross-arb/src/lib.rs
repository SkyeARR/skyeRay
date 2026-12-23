//! Quote, gate, and build the Whirlpool arb that the temporary scripts ran.
//!
//! A buy is a swap on the pool that pays more of the token per SOL. A sell is
//! the swap back on the cheaper pool. The signet settlement is SHA-256 of the
//! two signatures, not a second copy of the same-chain payment.

pub use clsag::{sign, verify, Clsag, ClsagJob};
mod clsag;
mod evm;
mod monero;
mod p2p;
mod signet;
mod sol_signer;

pub use evm::{basis_clears, basis_target_usdc, erc20_approve, erc20_transfer, exact_input_single, permit2_approve, quote_exact_input, round_trip_clears, Eip1559, EvmSigner};
pub use monero::{mainnet_address, one_time_output, public_keys, stagenet_address};
pub use p2p::{bisq_xmr_btc, cost_sats, discount_bps, flat_offer, maker_round_bps, premium_bps, proceeds_sats, spot_sats, tape};
pub use signet::{htlc_script, inbound_is_ours, p2wpkh_program, signet_address, SignetSigner, FOREIGN_VAULT};
pub use sol_signer::SolanaSigner;
use ed25519_dalek::VerifyingKey;
use sha2::Sha256;
use sha3::{Digest as _, Keccak256};

const TICK_ARRAY_SIZE: i32 = 88;
const FEE_DENOMINATOR: u128 = 1_000_000;

/// Whirlpool swap discriminator, SHA-256 of `global:swap`.
pub const SWAP_DISCRIMINATOR: [u8; 8] = [0xf8, 0xc6, 0x9e, 0x91, 0xe1, 0x75, 0x87, 0xc8];
/// Smallest sqrt price the Whirlpool program accepts.
pub const MIN_SQRT_PRICE: u128 = 4_295_048_016;
/// Largest sqrt price the Whirlpool program accepts.
pub const MAX_SQRT_PRICE: u128 = 79_226_673_515_401_279_992_447_579_055;

/// One decoded Whirlpool account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pool {
    /// Pool address.
    pub address: [u8; 32],
    /// Tick spacing.
    pub spacing: u16,
    /// Fee rate in hundredths of a basis point.
    pub fee_rate: u16,
    /// Active liquidity.
    pub liquidity: u128,
    /// Current sqrt price, Q64.64.
    pub sqrt_price: u128,
    /// Current tick.
    pub tick: i32,
    /// Token A mint. SOL for the recorded arbs.
    pub mint_a: [u8; 32],
    /// Token A vault.
    pub vault_a: [u8; 32],
    /// Token B mint.
    pub mint_b: [u8; 32],
    /// Token B vault.
    pub vault_b: [u8; 32],
}

/// Why a quote, account, or transaction was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArbError(pub &'static str);

impl std::fmt::Display for ArbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// The recorded route. Buy is the richer pool, sell is the cheaper pool.
#[derive(Clone, Copy)]
pub struct Route {
    /// Pool that pays more token per SOL.
    pub buy_pool: &'static str,
    /// Pool that charges less SOL per token.
    pub sell_pool: &'static str,
    /// Lamports wrapped into the buy.
    pub lamports: u64,
}

/// The two arbs that were read back from devnet.
pub const RECORDED_ROUTES: [Route; 2] = [
    Route {
        buy_pool: "Dj58GQgfDz6TzNE6dA5mtVtLb5hWv714YFz53ecoxbRn",
        sell_pool: "CFiGRMCLK1RbMRqt8s14TdfpQuueQdr3oVmZHsscqBQ4",
        lamports: 50_000,
    },
    Route {
        buy_pool: "Fk7LJVF5T4v5PtkcyYcF8Q4sZDeSzKTn8hXLB6Kcvs2i",
        sell_pool: "2vmHdB1qZETzvC4SPXMEXKbZGon8vjFyB8ECUwcYhtP4",
        lamports: 50_000,
    },
];

/// SOL returned by the two sells, as `getTransaction` reported it.
pub const RECORDED_SOL_OUT: [u64; 2] = [405_958, 388_783];

/// True when proceeds are more than the stake plus a further 10 percent.
#[must_use]
pub fn clears_ten_percent(proceeds: u128, all_in: u128) -> bool {
    match (proceeds.checked_mul(100), all_in.checked_mul(110)) {
        (Some(net), Some(need)) => net > need,
        _ => false,
    }
}

/// Which eligible pair this tick uses.
///
/// The index is the first 8 bytes of `keccak256(entropy)`, not a rotating
/// counter. A searcher that only watches the last pair cannot step to the next
/// one without the same entropy.
#[must_use]
pub fn naur_index(entropy: &[u8], eligible: usize) -> usize {
    if eligible == 0 {
        return 0;
    }
    let hash = naur_hash(entropy);
    let word = u64::from_be_bytes(hash[..8].try_into().unwrap_or([0; 8]));
    usize::try_from(word % u64::try_from(eligible).unwrap_or(1)).unwrap_or(0)
}

/// Stake inside `[lo, hi]`, from the next hash byte. A fixed size is a clock.
#[must_use]
pub fn naur_size(entropy: &[u8], lo: u64, hi: u64) -> u64 {
    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    let span = hi - lo;
    let hash = naur_hash(entropy);
    lo + span * u64::from(hash[8]) / 255
}

/// Milliseconds to wait, from a 16-bucket exponential table.
///
/// The bucket is hash byte 16. The weights are `-ln(u) / ln(2)` in
/// thousandths for the midpoint of each bucket, so the median bucket waits
/// about `median_ms` and no bucket is a fixed step from the last trade.
/// The result is clamped to 200..=5000.
#[must_use]
pub fn naur_delay_ms(entropy: &[u8], median_ms: u64) -> u64 {
    const WEIGHTS: [u64; 16] = [
        5_000, 3_416, 2_678, 2_193, 1_831, 1_541, 1_300, 1_094, 913, 752, 608, 476, 356, 245, 142, 46,
    ];
    let hash = naur_hash(entropy);
    let bucket = usize::from(hash[16] & 0x0f);
    let median = median_ms.clamp(1, 5_000);
    let delay = median.saturating_mul(WEIGHTS[bucket]) / 1_000;
    delay.clamp(200, 5_000)
}

fn naur_hash(entropy: &[u8]) -> [u8; 32] {
    let digest = Keccak256::digest(entropy);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Token B out for an exact SOL input, before price impact.
#[must_use]
pub fn quote_token_out(sol_in: u128, sqrt_price: u128, fee_rate: u128) -> Option<u128> {
    let fee = sol_in.checked_mul(fee_rate)?.checked_div(FEE_DENOMINATOR)?;
    let net = sol_in.checked_sub(fee)?;
    let (hi, lo) = mul_wide(net, sqrt_price);
    shr128_mul(hi, lo, sqrt_price)
}

/// SOL out for an exact token input, before price impact.
#[must_use]
pub fn quote_sol_out(token_in: u128, sqrt_price: u128, fee_rate: u128) -> Option<u128> {
    let fee = token_in.checked_mul(fee_rate)?.checked_div(FEE_DENOMINATOR)?;
    let net = token_in.checked_sub(fee)?;
    let (hi, lo) = mul_wide(sqrt_price, sqrt_price);
    div_256_by_256(net, 0, hi, lo)
}

fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    let a0 = u128::from(a as u64);
    let a1 = a >> 64;
    let b0 = u128::from(b as u64);
    let b1 = b >> 64;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & 0xffff_ffff_ffff_ffff) + (p10 & 0xffff_ffff_ffff_ffff);
    let lo = (p00 & 0xffff_ffff_ffff_ffff) | ((mid & 0xffff_ffff_ffff_ffff) << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

/// `(hi * 2^128 + lo) * factor / 2^128`, when the result fits in `u128`.
fn shr128_mul(hi: u128, lo: u128, factor: u128) -> Option<u128> {
    let (lo_hi, _lo_lo) = mul_wide(lo, factor);
    let (hi_hi, hi_lo) = mul_wide(hi, factor);
    let (mid, carry) = lo_hi.overflowing_add(hi_lo);
    if hi_hi != 0 || carry {
        return None;
    }
    Some(mid)
}

/// `(hi * 2^128 + lo) / (dhi * 2^128 + dlo)`.
fn div_256_by_256(hi: u128, lo: u128, dhi: u128, dlo: u128) -> Option<u128> {
    if dhi == 0 && dlo == 0 {
        return None;
    }
    if dhi == 0 {
        return div_wide(hi, lo, dlo);
    }
    let mut low = 0_u128;
    let mut high = hi.checked_div(dhi).unwrap_or(u128::MAX).saturating_add(1);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if cmp_product(mid, dhi, dlo, hi, lo) == std::cmp::Ordering::Greater {
            high = mid - 1;
        } else {
            low = mid;
        }
    }
    Some(low)
}

fn cmp_product(q: u128, dhi: u128, dlo: u128, nhi: u128, nlo: u128) -> std::cmp::Ordering {
    let (lo_hi, lo_lo) = mul_wide(q, dlo);
    let (hi_hi, hi_lo) = mul_wide(q, dhi);
    let (mid, carry) = lo_hi.overflowing_add(hi_lo);
    let top = hi_hi.saturating_add(u128::from(carry));
    if top > 0 {
        return std::cmp::Ordering::Greater;
    }
    (mid, lo_lo).cmp(&(nhi, nlo))
}

fn div_wide(hi: u128, lo: u128, divisor: u128) -> Option<u128> {
    if divisor == 0 || hi >= divisor {
        return None;
    }
    let mut quotient = 0_u128;
    let mut remainder = hi;
    for bit in (0_u32..128).rev() {
        let next = (lo >> bit) & 1;
        let (shifted, overflow) = remainder.overflowing_shl(1);
        remainder = shifted | next;
        if overflow || remainder >= divisor {
            remainder = remainder.wrapping_sub(divisor);
            quotient |= 1_u128 << bit;
        }
    }
    Some(quotient)
}

/// Minimum SOL the sell must return for `all_in` to clear 10 percent.
#[must_use]
pub fn ten_percent_floor(all_in: u128) -> Option<u128> {
    all_in.checked_mul(110)?.checked_div(100)
}

/// Buy-side floor. Ninety percent of the quoted token out, never zero when the quote is positive.
#[must_use]
pub fn buy_floor(quoted_token: u128) -> Option<u128> {
    let floor = quoted_token.checked_mul(90)?.checked_div(100)?;
    if floor == 0 && quoted_token > 0 {
        Some(1)
    } else {
        Some(floor)
    }
}

/// Round trip in SOL atoms. Fees are the pool fee, not the signature fee.
#[must_use]
pub fn quote_round_trip(sol_in: u128, buy: &Pool, sell: &Pool) -> Option<u128> {
    let token = quote_token_out(sol_in, buy.sqrt_price, u128::from(buy.fee_rate))?;
    quote_sol_out(token, sell.sqrt_price, u128::from(sell.fee_rate))
}

/// Basis points of `(high - low) / low`.
#[must_use]
pub fn spread_bps(low: u128, high: u128) -> Option<u128> {
    if low == 0 || high < low {
        return None;
    }
    high.checked_sub(low)?.checked_mul(10_000)?.checked_div(low)
}

/// Decode a Whirlpool account. The address is supplied by the caller.
pub fn decode_pool(address: [u8; 32], data: &[u8]) -> Result<Pool, ArbError> {
    if data.len() < 245 {
        return Err(ArbError("whirlpool account is short"));
    }
    Ok(Pool {
        address,
        spacing: read_u16(data, 41)?,
        fee_rate: read_u16(data, 45)?,
        liquidity: read_u128(data, 49)?,
        sqrt_price: read_u128(data, 65)?,
        tick: read_i32(data, 81)?,
        mint_a: read_32(data, 101)?,
        vault_a: read_32(data, 133)?,
        mint_b: read_32(data, 181)?,
        vault_b: read_32(data, 213)?,
    })
}

/// First tick of the array that contains `tick`.
pub fn tick_array_start(tick: i32, spacing: i32) -> Result<i32, ArbError> {
    if spacing <= 0 {
        return Err(ArbError("tick spacing"));
    }
    let span = spacing.checked_mul(TICK_ARRAY_SIZE).ok_or(ArbError("tick span"))?;
    let mut start = tick / span;
    if tick < 0 && tick % span != 0 {
        start = start.checked_sub(1).ok_or(ArbError("tick start"))?;
    }
    start.checked_mul(span).ok_or(ArbError("tick start"))
}

/// The three tick arrays a swap walks, lower for A to B and higher otherwise.
pub fn tick_array_starts(tick: i32, spacing: i32, a_to_b: bool) -> Result<[i32; 3], ArbError> {
    let span = spacing.checked_mul(TICK_ARRAY_SIZE).ok_or(ArbError("tick span"))?;
    let first = tick_array_start(tick, spacing)?;
    let step = if a_to_b { -span } else { span };
    Ok([
        first,
        first.checked_add(step).ok_or(ArbError("tick array"))?,
        first.checked_add(step.checked_mul(2).ok_or(ArbError("tick array"))?).ok_or(ArbError("tick array"))?,
    ])
}

/// Anchor swap data: amount, minimum out, sqrt limit, exact-in, direction.
#[must_use]
pub fn swap_data(amount: u64, min_out: u64, a_to_b: bool) -> [u8; 42] {
    let mut out = [0_u8; 42];
    out[..8].copy_from_slice(&SWAP_DISCRIMINATOR);
    out[8..16].copy_from_slice(&amount.to_le_bytes());
    out[16..24].copy_from_slice(&min_out.to_le_bytes());
    let limit = if a_to_b { MIN_SQRT_PRICE } else { MAX_SQRT_PRICE };
    out[24..40].copy_from_slice(&limit.to_le_bytes());
    out[40] = 1;
    out[41] = u8::from(a_to_b);
    out
}

/// SHA-256 of the buy signature immediately followed by the sell signature.
#[must_use]
pub fn settlement_tag(buy_sig: &str, sell_sig: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(buy_sig.as_bytes());
    hasher.update(sell_sig.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// `eth_call` data for Uniswap QuoterV2 `quoteExactInputSingle`.
pub fn sepolia_quote_call(amount_in: u128, fee: u32) -> Result<String, ArbError> {
    const WETH: &str = "fff9976782d46cc05630d1f6ebab18b2324d6b14";
    const USDC: &str = "1c7d4b196cb0c7b01d743fbc6116a902379c7238";
    let selector = keccak4("quoteExactInputSingle((address,address,uint256,uint24,uint160))")?;
    let mut data = String::from("0x");
    data.push_str(&hex(&selector));
    data.push_str(&word(WETH)?);
    data.push_str(&word(USDC)?);
    data.push_str(&hex_word(amount_in));
    data.push_str(&hex_word(u128::from(fee)));
    data.push_str(&hex_word(0));
    Ok(data)
}

/// Program address for `seeds`, or an error if every bump lands on the curve.
pub fn program_address(seeds: &[&[u8]], program: &[u8; 32]) -> Result<([u8; 32], u8), ArbError> {
    for bump in (0_u8..=255).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program);
        hasher.update(b"ProgramDerivedAddress");
        let digest = hasher.finalize();
        let mut candidate = [0_u8; 32];
        candidate.copy_from_slice(&digest);
        if VerifyingKey::from_bytes(&candidate).is_err() {
            return Ok((candidate, bump));
        }
    }
    Err(ArbError("no program address"))
}

/// Associated token address for the canonical token program.
pub fn associated_token_address(owner: &[u8; 32], mint: &[u8; 32]) -> Result<[u8; 32], ArbError> {
    let token = pubkey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")?;
    let program = pubkey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")?;
    Ok(program_address(&[owner, &token, mint], &program)?.0)
}

/// One account passed to an instruction.
#[derive(Clone, Copy)]
pub struct AccountMeta {
    /// Account address.
    pub pubkey: [u8; 32],
    /// Must sign the transaction.
    pub signer: bool,
    /// The instruction may write it.
    pub writable: bool,
}

/// A legacy instruction.
pub struct Instruction {
    /// Program that executes it.
    pub program: [u8; 32],
    /// Accounts, in program order.
    pub accounts: Vec<AccountMeta>,
    /// Instruction data.
    pub data: Vec<u8>,
}

/// Legacy message bytes. The caller signs these bytes.
pub fn compile_message(
    payer: &[u8; 32],
    instructions: &[Instruction],
    blockhash: &[u8; 32],
) -> Result<Vec<u8>, ArbError> {
    let mut order: Vec<AccountMeta> = Vec::new();
    let mut push = |meta: AccountMeta| -> Result<(), ArbError> {
        if let Some(existing) = order.iter_mut().find(|item| item.pubkey == meta.pubkey) {
            existing.signer |= meta.signer;
            existing.writable |= meta.writable;
            return Ok(());
        }
        if order.len() == 255 {
            return Err(ArbError("too many accounts"));
        }
        order.push(meta);
        Ok(())
    };
    push(AccountMeta { pubkey: *payer, signer: true, writable: true })?;
    for ix in instructions {
        for account in &ix.accounts {
            push(*account)?;
        }
        push(AccountMeta { pubkey: ix.program, signer: false, writable: false })?;
    }
    let mut writable_signers = Vec::new();
    let mut readonly_signers = Vec::new();
    let mut writable = Vec::new();
    let mut readonly = Vec::new();
    for account in order {
        match (account.signer, account.writable) {
            (true, true) => writable_signers.push(account.pubkey),
            (true, false) => readonly_signers.push(account.pubkey),
            (false, true) => writable.push(account.pubkey),
            (false, false) => readonly.push(account.pubkey),
        }
    }
    if writable_signers.first() != Some(payer) {
        return Err(ArbError("payer is not the first signer"));
    }
    let mut keys = writable_signers.clone();
    keys.extend(readonly_signers.iter().copied());
    keys.extend(writable.iter().copied());
    keys.extend(readonly.iter().copied());
    let mut message = Vec::new();
    let signatures = u8::try_from(writable_signers.len() + readonly_signers.len()).map_err(|_| ArbError("signers"))?;
    message.push(signatures);
    message.push(u8::try_from(readonly_signers.len()).map_err(|_| ArbError("signers"))?);
    message.push(u8::try_from(readonly.len()).map_err(|_| ArbError("accounts"))?);
    shortvec(&mut message, keys.len())?;
    for key in &keys {
        message.extend(key);
    }
    message.extend(blockhash);
    shortvec(&mut message, instructions.len())?;
    for ix in instructions {
        let program_index = keys.iter().position(|key| key == &ix.program).ok_or(ArbError("program index"))?;
        message.push(u8::try_from(program_index).map_err(|_| ArbError("program index"))?);
        shortvec(&mut message, ix.accounts.len())?;
        for account in &ix.accounts {
            let index = keys.iter().position(|key| key == &account.pubkey).ok_or(ArbError("account index"))?;
            message.push(u8::try_from(index).map_err(|_| ArbError("account index"))?);
        }
        shortvec(&mut message, ix.data.len())?;
        message.extend(&ix.data);
    }
    Ok(message)
}

/// Signed transaction packet for one ed25519 signature.
pub fn signed_transaction(signature: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 64 + message.len());
    out.push(1);
    out.extend(signature);
    out.extend(message);
    out
}

/// Idempotent associated-token create.
pub fn create_ata_ix(payer: &[u8; 32], owner: &[u8; 32], mint: &[u8; 32], ata: &[u8; 32]) -> Result<Instruction, ArbError> {
    Ok(Instruction {
        program: pubkey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")?,
        accounts: vec![
            AccountMeta { pubkey: *payer, signer: true, writable: true },
            AccountMeta { pubkey: *ata, signer: false, writable: true },
            AccountMeta { pubkey: *owner, signer: false, writable: false },
            AccountMeta { pubkey: *mint, signer: false, writable: false },
            AccountMeta { pubkey: pubkey("11111111111111111111111111111111")?, signer: false, writable: false },
            AccountMeta { pubkey: pubkey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")?, signer: false, writable: false },
        ],
        data: vec![1],
    })
}

/// System transfer of native lamports.
pub fn transfer_ix(from: &[u8; 32], to: &[u8; 32], lamports: u64) -> Result<Instruction, ArbError> {
    let mut data = vec![2, 0, 0, 0];
    data.extend(lamports.to_le_bytes());
    Ok(Instruction {
        program: pubkey("11111111111111111111111111111111")?,
        accounts: vec![
            AccountMeta { pubkey: *from, signer: true, writable: true },
            AccountMeta { pubkey: *to, signer: false, writable: true },
        ],
        data,
    })
}

/// SPL sync-native, instruction 17.
pub fn sync_native_ix(account: &[u8; 32]) -> Result<Instruction, ArbError> {
    Ok(Instruction {
        program: pubkey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")?,
        accounts: vec![AccountMeta { pubkey: *account, signer: false, writable: true }],
        data: vec![17],
    })
}

/// Request a compute-unit ceiling.
pub fn compute_limit_ix(units: u32) -> Result<Instruction, ArbError> {
    let mut data = vec![2];
    data.extend(units.to_le_bytes());
    Ok(Instruction {
        program: pubkey("ComputeBudget111111111111111111111111111111")?,
        accounts: Vec::new(),
        data,
    })
}

/// Memo with no accounts.
pub fn memo_ix(text: &str) -> Result<Instruction, ArbError> {
    Ok(Instruction {
        program: pubkey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")?,
        accounts: Vec::new(),
        data: text.as_bytes().to_vec(),
    })
}

/// Whirlpool swap. `min_out` is the slippage floor.
pub fn swap_ix(pool: &Pool, owner: &[u8; 32], ata_a: &[u8; 32], ata_b: &[u8; 32], amount: u64, min_out: u64, a_to_b: bool) -> Result<Instruction, ArbError> {
    let program = pubkey("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc")?;
    let starts = tick_array_starts(pool.tick, i32::from(pool.spacing), a_to_b)?;
    let mut arrays = [[0_u8; 32]; 3];
    for (slot, start) in starts.iter().enumerate() {
        let (address, _) = program_address(
            &[b"tick_array", &pool.address, start.to_string().as_bytes()],
            &program,
        )?;
        arrays[slot] = address;
    }
    // Writable: an adaptive-fee pool updates the oracle. A readonly oracle
    // fails that path. The sqrt-price limit is Whirlpool's own bound, not 0
    // and not Raydium's larger maximum, which the program rejects.
    let (oracle, _) = program_address(&[b"oracle", &pool.address], &program)?;
    Ok(Instruction {
        program,
        accounts: vec![
            AccountMeta { pubkey: pubkey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")?, signer: false, writable: false },
            AccountMeta { pubkey: *owner, signer: true, writable: false },
            AccountMeta { pubkey: pool.address, signer: false, writable: true },
            AccountMeta { pubkey: *ata_a, signer: false, writable: true },
            AccountMeta { pubkey: pool.vault_a, signer: false, writable: true },
            AccountMeta { pubkey: *ata_b, signer: false, writable: true },
            AccountMeta { pubkey: pool.vault_b, signer: false, writable: true },
            AccountMeta { pubkey: arrays[0], signer: false, writable: true },
            AccountMeta { pubkey: arrays[1], signer: false, writable: true },
            AccountMeta { pubkey: arrays[2], signer: false, writable: true },
            AccountMeta { pubkey: oracle, signer: false, writable: true },
        ],
        data: swap_data(amount, min_out, a_to_b).to_vec(),
    })
}

/// Buy-leg instructions: wrap SOL, swap A to B, memo the sell pool.
pub fn buy_instructions(owner: &[u8; 32], pool: &Pool, lamports: u64, min_out: u64, sell_pool: &str) -> Result<Vec<Instruction>, ArbError> {
    let wsol = pubkey("So11111111111111111111111111111111111111112")?;
    let ata_a = associated_token_address(owner, &wsol)?;
    let ata_b = associated_token_address(owner, &pool.mint_b)?;
    Ok(vec![
        compute_limit_ix(400_000)?,
        create_ata_ix(owner, owner, &wsol, &ata_a)?,
        create_ata_ix(owner, owner, &pool.mint_b, &ata_b)?,
        transfer_ix(owner, &ata_a, lamports)?,
        sync_native_ix(&ata_a)?,
        swap_ix(pool, owner, &ata_a, &ata_b, lamports, min_out, true)?,
        memo_ix(&format!("skye-arb-buy {sell_pool}"))?,
    ])
}

/// Sell-leg instructions: swap the whole token balance back to SOL.
pub fn sell_instructions(owner: &[u8; 32], pool: &Pool, token_in: u64, min_sol: u64, buy_pool: &str) -> Result<Vec<Instruction>, ArbError> {
    let wsol = pubkey("So11111111111111111111111111111111111111112")?;
    let ata_a = associated_token_address(owner, &wsol)?;
    let ata_b = associated_token_address(owner, &pool.mint_b)?;
    Ok(vec![
        compute_limit_ix(400_000)?,
        swap_ix(pool, owner, &ata_a, &ata_b, token_in, min_sol, false)?,
        memo_ix(&format!("skye-arb-sell {buy_pool}"))?,
    ])
}

/// Base58-decode a 32-byte Solana address.
pub fn pubkey(text: &str) -> Result<[u8; 32], ArbError> {
    let bytes = b58_decode(text)?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| ArbError("address length"))?;
    Ok(array)
}

/// Base58-encode.
#[must_use]
pub fn b58_encode(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut digits = vec![0_u8];
    for byte in bytes {
        let mut carry = u32::from(*byte);
        for digit in digits.iter_mut().rev() {
            carry += u32::from(*digit) * 256;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.insert(0, (carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = "1".repeat(zeros);
    for digit in digits {
        if !(out.len() == zeros && digit == 0) {
            out.push(ALPHA[digit as usize] as char);
        }
    }
    if out.is_empty() {
        out.push('1');
    }
    out
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, ArbError> {
    let bytes: [u8; 2] = data.get(at..at + 2).ok_or(ArbError("short read"))?.try_into().map_err(|_| ArbError("short read"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_i32(data: &[u8], at: usize) -> Result<i32, ArbError> {
    let bytes: [u8; 4] = data.get(at..at + 4).ok_or(ArbError("short read"))?.try_into().map_err(|_| ArbError("short read"))?;
    Ok(i32::from_le_bytes(bytes))
}

fn read_u128(data: &[u8], at: usize) -> Result<u128, ArbError> {
    let bytes: [u8; 16] = data.get(at..at + 16).ok_or(ArbError("short read"))?.try_into().map_err(|_| ArbError("short read"))?;
    Ok(u128::from_le_bytes(bytes))
}

fn read_32(data: &[u8], at: usize) -> Result<[u8; 32], ArbError> {
    data.get(at..at + 32).ok_or(ArbError("short read"))?.try_into().map_err(|_| ArbError("short read"))
}

fn shortvec(out: &mut Vec<u8>, len: usize) -> Result<(), ArbError> {
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| ArbError("shortvec"))?);
        Ok(())
    } else if len < 0x4000 {
        out.push(u8::try_from(len & 0x7f).map_err(|_| ArbError("shortvec"))? | 0x80);
        out.push(u8::try_from(len >> 7).map_err(|_| ArbError("shortvec"))?);
        Ok(())
    } else {
        Err(ArbError("shortvec"))
    }
}

fn keccak4(signature: &str) -> Result<[u8; 4], ArbError> {
    let digest = Keccak256::digest(signature.as_bytes());
    digest.get(..4).ok_or(ArbError("selector"))?.try_into().map_err(|_| ArbError("selector"))
}

fn word(hex_body: &str) -> Result<String, ArbError> {
    if hex_body.len() > 64 || !hex_body.chars().all(|char| char.is_ascii_hexdigit()) {
        return Err(ArbError("word"));
    }
    Ok(format!("{hex_body:0>64}"))
}

fn hex_word(value: u128) -> String {
    format!("{value:064x}")
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn b58_decode(text: &str) -> Result<Vec<u8>, ArbError> {
    const ALPHA: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = text.bytes().take_while(|byte| *byte == b'1').count();
    let mut bytes = vec![0_u8];
    for char in text.bytes() {
        let value = ALPHA.iter().position(|item| *item == char).ok_or(ArbError("base58"))?;
        let mut carry = u32::try_from(value).map_err(|_| ArbError("base58"))?;
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0_u8; zeros];
    out.extend(bytes.into_iter().skip_while(|byte| *byte == 0));
    Ok(out)
}

/// 32-byte Solana blockhash.
pub fn blockhash_bytes(text: &str) -> Result<[u8; 32], ArbError> {
    let bytes = b58_decode(text)?;
    bytes.try_into().map_err(|_| ArbError("blockhash"))
}

#[cfg(test)]
mod tests {
    use super::{
        clears_ten_percent, decode_pool, naur_delay_ms, naur_index, naur_size, program_address, pubkey, quote_sol_out, quote_token_out,
        sepolia_quote_call, settlement_tag, spread_bps, swap_data, ten_percent_floor, tick_array_start, RECORDED_SOL_OUT,
        SWAP_DISCRIMINATOR,
    };

    #[test]
    fn naur_pick_is_not_a_counter() {
        let left = naur_index(b"slot-a", 2);
        let right = naur_index(b"slot-b", 2);
        assert!(left < 2 && right < 2);
        assert_ne!(naur_size(b"slot-a", 30_000, 70_000), naur_size(b"slot-b", 30_000, 70_000));
        let delay = naur_delay_ms(b"slot-a", 800);
        assert!((200..=5_000).contains(&delay));
        assert_eq!(naur_index(b"slot-a", 0), 0);
        assert_eq!(naur_size(b"slot-a", 70_000, 30_000), naur_size(b"slot-a", 30_000, 70_000));
    }

    #[test]
    fn recorded_fills_clear_ten_percent() -> Result<(), String> {
        for sol_out in RECORDED_SOL_OUT {
            let all_in = 50_000_u128 + 10_000;
            if !clears_ten_percent(u128::from(sol_out), all_in) {
                return Err(format!("{sol_out} did not clear"));
            }
        }
        if ten_percent_floor(60_000) != Some(66_000) {
            return Err("floor".into());
        }
        Ok(())
    }

    #[test]
    fn exact_ten_percent_proceeds_do_not_clear() {
        assert!(!clears_ten_percent(110, 100), "exact 10 percent is the boundary artifact");
        assert!(clears_ten_percent(111, 100));
        assert!(!clears_ten_percent(0, 0));
    }

    #[test]
    fn settlement_tags_match_the_signet_scripts() -> Result<(), String> {
        let first = settlement_tag(
            "5StxMFd1UYs8iRjQvrmjaq2cyoZqHWs272pA4RvzsE7YxV6fgBDqkReiZi8Wp3oBv8he2ajG5xvFaXZAteMd6W8H",
            "2o294zw8UjrcGdey7Zkp71opU7ywmB4cYA87h16SDdDyAu8UHSt9y5Pf7f2hbbetppRraQKQSkwMACuCWfYPoNvU",
        );
        let second = settlement_tag(
            "4t2S2ok2yZCkkstnAZFQjVZXegmVSnY2G2RTSGi7Xba4YZYgWbgoGgsMQkUmejBvfHKQTwyAGWjiNMUQxZw7nA5r",
            "5LK3LvspssmG1PL8keWPb7CpPUYpWNjRuNTwqdvqHgMZwk6xrFx25LWWr17UUq98sZqxuVi24h3MQAA9nhqVDu3V",
        );
        if hex_of(&first) != "f024f87a2aae8861f34fdde366fad6c59cbb8fe8e287f138eacb273ed77ca115" {
            return Err(hex_of(&first));
        }
        if hex_of(&second) != "8c4625f83afea982084d383fcbaa92c399a0ca7bf023dd3a0c4868787ab7293a" {
            return Err(hex_of(&second));
        }
        Ok(())
    }

    #[test]
    fn oracle_and_tick_array_match_solana_web3() -> Result<(), String> {
        let program = pubkey("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc").map_err(|err| err.0.to_string())?;
        let pool = pubkey("Dj58GQgfDz6TzNE6dA5mtVtLb5hWv714YFz53ecoxbRn").map_err(|err| err.0.to_string())?;
        let (oracle, _) = program_address(&[b"oracle", &pool], &program).map_err(|err| err.0.to_string())?;
        let (tick, _) = program_address(&[b"tick_array", &pool, b"-39424"], &program).map_err(|err| err.0.to_string())?;
        let owner = pubkey("yVaskyYvgd1VKHKAYdgAQbT2UvhCxw26PBy2va97GHz").map_err(|err| err.0.to_string())?;
        let wsol = pubkey("So11111111111111111111111111111111111111112").map_err(|err| err.0.to_string())?;
        let ata = super::associated_token_address(&owner, &wsol).map_err(|err| err.0.to_string())?;
        expect_b58(&oracle, "BTNQvhL2Vvek97Zgj1C6vwi7uYdep6Ah39R6Gc3WhbgQ")?;
        expect_b58(&tick, "A8n12nhUTyqSpCj1KFdweLrWpWx4SNnyvqAnD4kMSPKS")?;
        expect_b58(&ata, "SWXGe7zifewrrPGmcT27Zd5HqjT8hBfQgRzFGaADefQ")?;
        Ok(())
    }

    #[test]
    fn tick_start_and_swap_prefix() -> Result<(), String> {
        if tick_array_start(-37988, 64).map_err(|err| err.0.to_string())? != -39424 {
            return Err("tick start".into());
        }
        if swap_data(50_000, 1, true)[..8] != SWAP_DISCRIMINATOR {
            return Err("swap discriminator".into());
        }
        Ok(())
    }

    #[test]
    fn quote_math_and_sepolia_selector() -> Result<(), String> {
        let sqrt = 1_u128 << 64;
        let out = quote_token_out(1_000, sqrt, 0).ok_or("quote")?;
        if out != 1_000 {
            return Err(format!("token out {out}"));
        }
        let back = quote_sol_out(out, sqrt, 0).ok_or("quote back")?;
        if back != 1_000 {
            return Err(format!("sol out {back}"));
        }
        if spread_bps(20, 22) != Some(1_000) {
            return Err("spread".into());
        }
        let call = sepolia_quote_call(100_000_000_000_000, 100).map_err(|err| err.0.to_string())?;
        if !call.starts_with("0xc6a5026a") {
            return Err(call);
        }
        let mut data = vec![0_u8; 245];
        data[41] = 64;
        let pool = decode_pool([7_u8; 32], &data).map_err(|err| err.0.to_string())?;
        if pool.spacing != 64 || pool.address != [7_u8; 32] {
            return Err("decode".into());
        }
        Ok(())
    }

    fn expect_b58(bytes: &[u8; 32], expected: &str) -> Result<(), String> {
        let got = super::b58_encode(bytes);
        if got != expected {
            return Err(format!("{got} != {expected}"));
        }
        Ok(())
    }

    fn hex_of(bytes: &[u8]) -> String {
        const HEX: &[u8] = b"0123456789abcdef";
        let mut out = String::new();
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0xf) as usize] as char);
        }
        out
    }
}

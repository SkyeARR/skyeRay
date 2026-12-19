//! Signet settlement signer. One input, a payment to a different address,
//! optional change, and an OP_RETURN of the arb tag.

use k256::ecdsa::SigningKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::ArbError;

/// Holds a secp256k1 key and pays a settlement that is not to itself.
pub struct SignetSigner {
    key: SigningKey,
}

impl SignetSigner {
    /// Load a 32-byte scalar.
    pub fn from_scalar(scalar: [u8; 32]) -> Result<Self, ArbError> {
        SigningKey::from_slice(&scalar).map(|key| Self { key }).map_err(|_| ArbError("signet scalar"))
    }

    /// Witness program of this key.
    #[must_use]
    pub fn program(&self) -> [u8; 20] {
        hash160(&compressed_pub(&self.key))
    }

    /// `tb1` address of this key.
    #[must_use]
    pub fn address(&self) -> String {
        signet_address(&compressed_pub(&self.key))
    }

    /// Sign a one-input settlement. Change goes back to this key when it clears dust.
    pub fn settle(&self, txid: &[u8; 32], vout: u32, in_value: u64, dest_program: &[u8; 20], tag: &[u8; 32]) -> Result<Vec<u8>, ArbError> {
        if dest_program == &hash160(&compressed_pub(&self.key)) {
            return Err(ArbError("settlement pays the sender"));
        }
        let fee = 500_u64;
        let pay = 9_500_u64;
        let (dest_value, change) = if in_value > pay + fee + 546 {
            (pay, in_value - pay - fee)
        } else if in_value > fee + 546 {
            (in_value - fee, 0)
        } else {
            return Err(ArbError("utxo cannot settle"));
        };
        let spent = hash160(&compressed_pub(&self.key));
        let mut outputs = Vec::new();
        push_p2wpkh(&mut outputs, dest_value, dest_program);
        if change >= 546 {
            push_p2wpkh(&mut outputs, change, &spent);
        }
        push_op_return(&mut outputs, tag);
        let mut outpoint = txid.to_vec();
        outpoint.reverse();
        outpoint.extend(vout.to_le_bytes());
        let sequence = 0xffff_ffff_u32;
        let mut script_code = vec![0x19, 0x76, 0xa9, 0x14];
        script_code.extend(spent);
        script_code.extend([0x88, 0xac]);
        let mut preimage = Vec::new();
        preimage.extend(1_u32.to_le_bytes());
        preimage.extend(dsha256(&outpoint));
        preimage.extend(dsha256(&sequence.to_le_bytes()));
        preimage.extend(&outpoint);
        preimage.extend(&script_code);
        preimage.extend(in_value.to_le_bytes());
        preimage.extend(sequence.to_le_bytes());
        preimage.extend(dsha256(&outputs));
        preimage.extend(0_u32.to_le_bytes());
        preimage.extend(1_u32.to_le_bytes());
        let sighash = dsha256(&preimage);
        let (sig, _) = self.key.sign_prehash_recoverable(&sighash).map_err(|_| ArbError("signet sign"))?;
        let mut witness_sig = der_sig(&sig.to_bytes())?;
        witness_sig.push(0x01);
        let public = compressed_pub(&self.key);
        let mut raw = Vec::new();
        raw.extend(1_u32.to_le_bytes());
        raw.push(0x00);
        raw.push(0x01);
        raw.push(0x01);
        raw.extend(&outpoint);
        raw.push(0x00);
        raw.extend(sequence.to_le_bytes());
        raw.push(if change >= 546 { 3 } else { 2 });
        raw.extend(&outputs);
        raw.push(0x02);
        raw.push(u8::try_from(witness_sig.len()).map_err(|_| ArbError("witness"))?);
        raw.extend(witness_sig);
        raw.push(u8::try_from(public.len()).map_err(|_| ArbError("witness"))?);
        raw.extend(public);
        raw.extend(0_u32.to_le_bytes());
        Ok(raw)
    }

    /// `bc1` address of this key.
    #[must_use]
    pub fn mainnet_address(&self) -> String {
        bech32("bc", 0, &self.program())
    }

    /// One input, a payment, change back to this key, and a short memo.
    #[allow(clippy::too_many_arguments)]
    pub fn pay_memo(&self, txid: &[u8; 32], vout: u32, in_value: u64, dest_program: &[u8; 20], dest_value: u64, fee: u64, memo: &[u8]) -> Result<Vec<u8>, ArbError> {
        if memo.is_empty() || memo.len() > 80 {
            return Err(ArbError("memo length"));
        }
        if dest_program == &self.program() {
            return Err(ArbError("payment pays the sender"));
        }
        if dest_value < 1_000 || fee == 0 {
            return Err(ArbError("dust or fee"));
        }
        let change = in_value.checked_sub(dest_value).and_then(|left| left.checked_sub(fee)).ok_or(ArbError("insufficient"))?;
        if change != 0 && change < 546 {
            return Err(ArbError("change dust"));
        }
        let spent = self.program();
        let mut outputs = Vec::new();
        push_p2wpkh(&mut outputs, dest_value, dest_program);
        if change >= 546 {
            push_p2wpkh(&mut outputs, change, &spent);
        }
        push_memo(&mut outputs, memo)?;
        assemble(self, txid, vout, in_value, &spent, &outputs, change >= 546)
    }

    /// Change back to this key, plus an OP_RETURN tag. Nothing is paid to a third party.
    pub fn anchor(&self, txid: &[u8; 32], vout: u32, in_value: u64, tag: &[u8; 32]) -> Result<Vec<u8>, ArbError> {
        let fee = 300_u64;
        let change = in_value.checked_sub(fee).ok_or(ArbError("insufficient"))?;
        if change < 546 {
            return Err(ArbError("change dust"));
        }
        let spent = self.program();
        let mut outputs = Vec::new();
        push_p2wpkh(&mut outputs, change, &spent);
        push_op_return(&mut outputs, tag);
        assemble(self, txid, vout, in_value, &spent, &outputs, false)
    }
}

/// `tb1` address for a compressed public key.
#[must_use]
pub fn signet_address(public: &[u8]) -> String {
    bech32("tb", 0, &hash160(public))
}

fn push_p2wpkh(out: &mut Vec<u8>, value: u64, program: &[u8]) {
    out.extend(value.to_le_bytes());
    out.push(0x16);
    out.push(0x00);
    out.push(0x14);
    out.extend(program);
}

fn push_op_return(out: &mut Vec<u8>, tag: &[u8; 32]) {
    out.extend(0_u64.to_le_bytes());
    out.push(34);
    out.push(0x6a);
    out.push(0x20);
    out.extend(tag);
}

fn push_memo(out: &mut Vec<u8>, memo: &[u8]) -> Result<(), ArbError> {
    let script_len = memo.len().checked_add(2).ok_or(ArbError("memo"))?;
    out.extend(0_u64.to_le_bytes());
    out.push(u8::try_from(script_len).map_err(|_| ArbError("memo"))?);
    out.push(0x6a);
    out.push(u8::try_from(memo.len()).map_err(|_| ArbError("memo"))?);
    out.extend(memo);
    Ok(())
}

fn assemble(signer: &SignetSigner, txid: &[u8; 32], vout: u32, in_value: u64, spent: &[u8; 20], outputs: &[u8], has_change: bool) -> Result<Vec<u8>, ArbError> {
    let mut outpoint = txid.to_vec();
    outpoint.reverse();
    outpoint.extend(vout.to_le_bytes());
    let sequence = 0xffff_ffff_u32;
    let mut script_code = vec![0x19, 0x76, 0xa9, 0x14];
    script_code.extend(spent);
    script_code.extend([0x88, 0xac]);
    let mut preimage = Vec::new();
    preimage.extend(1_u32.to_le_bytes());
    preimage.extend(dsha256(&outpoint));
    preimage.extend(dsha256(&sequence.to_le_bytes()));
    preimage.extend(&outpoint);
    preimage.extend(&script_code);
    preimage.extend(in_value.to_le_bytes());
    preimage.extend(sequence.to_le_bytes());
    preimage.extend(dsha256(outputs));
    preimage.extend(0_u32.to_le_bytes());
    preimage.extend(1_u32.to_le_bytes());
    let sighash = dsha256(&preimage);
    let (sig, _) = signer.key.sign_prehash_recoverable(&sighash).map_err(|_| ArbError("sign"))?;
    let mut witness_sig = der_sig(&sig.to_bytes())?;
    witness_sig.push(0x01);
    let public = compressed_pub(&signer.key);
    let mut raw = Vec::new();
    raw.extend(1_u32.to_le_bytes());
    raw.push(0x00);
    raw.push(0x01);
    raw.push(0x01);
    raw.extend(&outpoint);
    raw.push(0x00);
    raw.extend(sequence.to_le_bytes());
    raw.push(if has_change { 3 } else { 2 });
    raw.extend(outputs);
    raw.push(0x02);
    raw.push(u8::try_from(witness_sig.len()).map_err(|_| ArbError("witness"))?);
    raw.extend(witness_sig);
    raw.push(u8::try_from(public.len()).map_err(|_| ArbError("witness"))?);
    raw.extend(public);
    raw.extend(0_u32.to_le_bytes());
    Ok(raw)
}

/// 20-byte witness program for a `bc1q` address. Anything else is refused.
pub fn p2wpkh_program(address: &str) -> Result<[u8; 20], ArbError> {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let (hrp, rest) = address.split_once('1').ok_or(ArbError("address"))?;
    if hrp != "bc" || rest.len() < 8 {
        return Err(ArbError("not a mainnet witness address"));
    }
    let mut values = Vec::new();
    for byte in rest.bytes() {
        let index = CHARSET.iter().position(|item| *item == byte).ok_or(ArbError("address"))?;
        values.push(u8::try_from(index).map_err(|_| ArbError("address"))?);
    }
    if values.len() < 7 {
        return Err(ArbError("address"));
    }
    let payload = &values[..values.len() - 6];
    if payload.first() != Some(&0) {
        return Err(ArbError("witness version"));
    }
    let mut acc = 0_u32;
    let mut bits = 0;
    let mut program = Vec::new();
    for value in &payload[1..] {
        acc = (acc << 5) | u32::from(*value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            program.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| ArbError("address"))?);
        }
    }
    if program.len() != 20 {
        return Err(ArbError("witness program"));
    }
    let mut out = [0_u8; 20];
    out.copy_from_slice(&program);
    if bech32("bc", 0, &out) != address {
        return Err(ArbError("address checksum"));
    }
    Ok(out)
}

fn compressed_pub(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_encoded_point(true).as_bytes().to_vec()
}

fn hash160(bytes: &[u8]) -> [u8; 20] {
    let mut out = [0_u8; 20];
    out.copy_from_slice(&Ripemd160::digest(Sha256::digest(bytes)));
    out
}

fn dsha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(&Sha256::digest(Sha256::digest(bytes)));
    out
}

fn der_sig(compact: &[u8]) -> Result<Vec<u8>, ArbError> {
    fn int(bytes: &[u8]) -> Result<Vec<u8>, ArbError> {
        let mut body: Vec<u8> = bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
        if body.is_empty() {
            body.push(0);
        }
        if body[0] & 0x80 != 0 {
            body.insert(0, 0);
        }
        let len = u8::try_from(body.len()).map_err(|_| ArbError("der"))?;
        let mut out = vec![0x02, len];
        out.extend(body);
        Ok(out)
    }
    let r = int(&compact[..32])?;
    let s = int(&compact[32..])?;
    let len = u8::try_from(r.len() + s.len()).map_err(|_| ArbError("der"))?;
    let mut out = vec![0x30, len];
    out.extend(r);
    out.extend(s);
    Ok(out)
}

fn bech32(hrp: &str, version: u8, program: &[u8]) -> String {
    bech32_string(hrp, version, program).unwrap_or_default()
}

fn bech32_string(hrp: &str, version: u8, program: &[u8]) -> Result<String, ()> {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = vec![version];
    let mut acc = 0_u32;
    let mut bits = 0;
    for byte in program {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let poly = bech32_polymod(hrp, &data);
    let mut out = String::new();
    out.push_str(hrp);
    out.push('1');
    for value in data {
        out.push(CHARSET[usize::from(value)] as char);
    }
    for index in 0..6 {
        let shift = 5 * (5 - index);
        let symbol = usize::try_from((poly >> shift) & 31).map_err(|_| ())?;
        out.push(CHARSET[symbol] as char);
    }
    Ok(out)
}

fn bech32_polymod(hrp: &str, data: &[u8]) -> u32 {
    let mut values = Vec::new();
    for byte in hrp.bytes() {
        values.push(byte >> 5);
    }
    values.push(0);
    for byte in hrp.bytes() {
        values.push(byte & 31);
    }
    values.extend(data);
    values.extend([0, 0, 0, 0, 0, 0]);
    let generators = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1_u32;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, poly) in generators.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                chk ^= poly;
            }
        }
    }
    chk ^ 1
}

/// THORChain Asgard inbound. Paying it gives them custody of the bitcoin.
pub const FOREIGN_VAULT: &str = "bc1q94d269y7agguvnt0vsh58equln7ra3wmdvjmr7";

/// A refundable Bitcoin script we control on both paths.
pub struct OwnHtlc {
    /// P2WSH address of the script.
    pub address: String,
    /// SHA-256 of the preimage. The preimage stays derived from this key.
    pub secret_hash: [u8; 32],
    /// Absolute locktime after which the refund path is valid.
    pub locktime: u32,
}

impl SignetSigner {
    /// Hashlock we can claim or refund. It is not a third-party vault.
    #[must_use]
    pub fn own_htlc(&self) -> OwnHtlc {
        let public = compressed_pub(&self.key);
        let mut claim = [0_u8; 33];
        claim.copy_from_slice(&public);
        let material: [&[u8]; 2] = [&public, b"skyeray-own-swap"];
        let preimage = Sha256::digest(material.concat());
        let mut secret_hash = [0_u8; 32];
        secret_hash.copy_from_slice(&Sha256::digest(preimage));
        let locktime = 1_800_000_000;
        let script = htlc_script(&secret_hash, &claim, &claim, locktime);
        let program = Sha256::digest(&script);
        OwnHtlc { address: bech32("bc", 0, &program), secret_hash, locktime }
    }

    /// Seed for the stagenet Monero rail. Not a mainnet spend key export.
    #[must_use]
    pub fn monero_seed(&self) -> [u8; 32] {
        let public = compressed_pub(&self.key);
        let material: [&[u8]; 2] = [&public, b"skyeray-monero-stagenet"];
        let digest = Sha256::digest(material.concat());
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// True only for our hashlock, and never for the Asgard address.
#[must_use]
pub fn inbound_is_ours(inbound: &str, own: &str) -> bool {
    inbound == own && inbound != FOREIGN_VAULT
}

/// `OP_IF` hashlock, `OP_ELSE` refund after `locktime`.
#[must_use]
pub fn htlc_script(secret_hash: &[u8; 32], claim: &[u8; 33], refund: &[u8; 33], locktime: u32) -> Vec<u8> {
    let mut script = vec![0x63, 0xa8, 0x20];
    script.extend(secret_hash);
    script.push(0x88);
    script.push(0x21);
    script.extend(claim);
    script.push(0xac);
    script.push(0x67);
    push_num(&mut script, locktime);
    script.extend([0xb1, 0x75, 0x21]);
    script.extend(refund);
    script.push(0xac);
    script.push(0x68);
    script
}

fn push_num(script: &mut Vec<u8>, value: u32) {
    if value == 0 {
        script.push(0x00);
        return;
    }
    let bytes = value.to_le_bytes();
    let mut body: Vec<u8> = bytes.into_iter().rev().skip_while(|byte| *byte == 0).collect();
    body.reverse();
    if body.last().is_some_and(|byte| byte & 0x80 != 0) {
        body.push(0x00);
    }
    let len = u8::try_from(body.len()).unwrap_or(0);
    script.push(len);
    script.extend(body);
}

#[cfg(test)]
mod tests {
    use super::SignetSigner;

    #[test]
    fn settlement_is_not_a_self_payment() -> Result<(), String> {
        let signer = SignetSigner::from_scalar([4_u8; 32]).map_err(|err| err.0.to_string())?;
        let mut txid = [0_u8; 32];
        txid[31] = 9;
        let raw = signer.settle(&txid, 0, 20_000, &[7_u8; 20], &[1_u8; 32]).map_err(|err| err.0.to_string())?;
        if !raw.windows(34).any(|window| window[0] == 0x6a && window[1] == 0x20 && window[2..] == [1_u8; 32]) {
            return Err("missing tag".into());
        }
        if signer.address() == crate::signet_address(&[7_u8; 32]) {
            return Err("destination collided".into());
        }
        Ok(())
    }

    #[test]
    fn anchor_pays_only_the_same_key() -> Result<(), String> {
        let signer = SignetSigner::from_scalar([4_u8; 32]).map_err(|err| err.0.to_string())?;
        let mut txid = [0_u8; 32];
        txid[0] = 3;
        let raw = signer.anchor(&txid, 1, 20_078, &[9_u8; 32]).map_err(|err| err.0.to_string())?;
        if raw.len() < 80 || !raw.windows(32).any(|window| window == [9_u8; 32]) {
            return Err("anchor was not signed around the tag".into());
        }
        Ok(())
    }

    #[test]
    fn asgard_is_never_our_inbound() -> Result<(), String> {
        let signer = SignetSigner::from_scalar([4_u8; 32]).map_err(|err| err.0.to_string())?;
        let own = signer.own_htlc();
        let script = super::htlc_script(&own.secret_hash, &[2_u8; 33], &[3_u8; 33], own.locktime);
        if script.first() != Some(&0x63) || script.last() != Some(&0x68) {
            return Err("script shape".into());
        }
        if own.address == super::FOREIGN_VAULT || !own.address.starts_with("bc1q") || own.address.len() < 60 {
            return Err(own.address);
        }
        if super::inbound_is_ours(super::FOREIGN_VAULT, super::FOREIGN_VAULT) || !super::inbound_is_ours(&own.address, &own.address) {
            return Err("custody check".into());
        }
        Ok(())
    }
}

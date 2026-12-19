//! CLSAG as Monero builds it in `CLSAG_Gen`.
//!
//! `s = a − c (μ_P p + μ_C z)`. The point hash is cofactor-cleared Keccak.
//! It is not `ge_fromfe`, so a node will not accept the signature until that map matches.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};

use crate::ArbError;

/// One CLSAG. `aux` is the auxiliary image divided by the cofactor.
pub struct Clsag {
    /// Response scalars, one per ring member.
    pub s: Vec<[u8; 32]>,
    /// Challenge at ring index 0.
    pub c1: [u8; 32],
    /// Key image.
    pub image: [u8; 32],
    /// Auxiliary image, already multiplied by `8^{-1}`.
    pub aux: [u8; 32],
}

/// Inputs to one signature.
pub struct ClsagJob<'a> {
    /// 32-byte message.
    pub message: &'a [u8; 32],
    /// Spend scalar.
    pub spend: &'a [u8; 32],
    /// Commitment mask.
    pub blind: &'a [u8; 32],
    /// Index of the real member.
    pub real: usize,
    /// Ring public keys.
    pub keys: &'a [[u8; 32]],
    /// Ring commitments, before the offset is removed.
    pub commits: &'a [[u8; 32]],
    /// Commitment offset.
    pub offset: &'a [u8; 32],
    /// Seed for the nonce and the decoy scalars.
    pub seed: &'a [u8; 32],
}

/// Sign one ring.
pub fn sign(job: ClsagJob<'_>) -> Result<Clsag, ArbError> {
    let n = job.keys.len();
    if n == 0 || n != job.commits.len() || job.real >= n {
        return Err(ArbError("clsag ring"));
    }
    let spend = Scalar::from_bytes_mod_order(*job.spend);
    let blind = Scalar::from_bytes_mod_order(*job.blind);
    let keys = points(job.keys)?;
    let commits = nonzero(job.commits, job.offset)?;
    let hashed: Vec<EdwardsPoint> = job.keys.iter().map(hash_to_point).collect();
    let image = spend * hashed[job.real];
    let aux_full = blind * hashed[job.real];
    let inv8 = Scalar::from(8_u64).invert();
    let aux = inv8 * aux_full;
    let image_b = image.compress().to_bytes();
    let aux_b = aux.compress().to_bytes();
    let commit_b = compress_all(&commits);
    let mu_p = hash_scalar(&pack(&[domain("CLSAG_agg_0")], job.keys, &commit_b, &image_b, &aux_b, job.offset));
    let mu_c = hash_scalar(&pack(&[domain("CLSAG_agg_1")], job.keys, &commit_b, &image_b, &aux_b, job.offset));
    let nonce = expand(job.seed, b"a", 0);
    let mut left = &nonce * ED25519_BASEPOINT_TABLE;
    let mut right = nonce * hashed[job.real];
    let mut challenge = round_hash(job.message, job.keys, &commit_b, job.offset, &left, &right);
    let mut responses = vec![[0_u8; 32]; n];
    let mut c1 = challenge.to_bytes();
    let mut index = (job.real + 1) % n;
    if index == 0 {
        c1 = challenge.to_bytes();
    }
    while index != job.real {
        let response = expand(job.seed, b"s", index);
        responses[index] = response.to_bytes();
        let cp = mu_p * challenge;
        let cc = mu_c * challenge;
        left = &response * ED25519_BASEPOINT_TABLE + cp * keys[index] + cc * commits[index];
        right = response * hashed[index] + cp * image + cc * aux_full;
        challenge = round_hash(job.message, job.keys, &commit_b, job.offset, &left, &right);
        index = (index + 1) % n;
        if index == 0 {
            c1 = challenge.to_bytes();
        }
    }
    let mixed = mu_p * spend + mu_c * blind;
    responses[job.real] = (nonce - challenge * mixed).to_bytes();
    Ok(Clsag { s: responses, c1, image: image_b, aux: aux_b })
}

/// Recompute the round and accept only when the challenge returns to `c1`.
pub fn verify(message: &[u8; 32], sig: &Clsag, keys: &[[u8; 32]], commits: &[[u8; 32]], offset: &[u8; 32]) -> Result<bool, ArbError> {
    let n = keys.len();
    if n == 0 || n != commits.len() || sig.s.len() != n {
        return Err(ArbError("clsag ring"));
    }
    let points = points(keys)?;
    let commits = nonzero(commits, offset)?;
    let commit_b = compress_all(&commits);
    let image = decompress(&sig.image).ok_or(ArbError("clsag image"))?;
    let aux = decompress(&sig.aux).ok_or(ArbError("clsag aux"))?;
    let aux_full = aux.mul_by_cofactor();
    if image.is_small_order() || aux_full.is_small_order() {
        return Ok(false);
    }
    let mu_p = hash_scalar(&pack(&[domain("CLSAG_agg_0")], keys, &commit_b, &sig.image, &sig.aux, offset));
    let mu_c = hash_scalar(&pack(&[domain("CLSAG_agg_1")], keys, &commit_b, &sig.image, &sig.aux, offset));
    let mut challenge = Scalar::from_bytes_mod_order(sig.c1);
    for index in 0..n {
        let response = Scalar::from_bytes_mod_order(sig.s[index]);
        let cp = mu_p * challenge;
        let cc = mu_c * challenge;
        let hashed = hash_to_point(&keys[index]);
        let left = &response * ED25519_BASEPOINT_TABLE + cp * points[index] + cc * commits[index];
        let right = response * hashed + cp * image + cc * aux_full;
        challenge = round_hash(message, keys, &commit_b, offset, &left, &right);
    }
    Ok(challenge.to_bytes() == sig.c1)
}

fn round_hash(message: &[u8; 32], keys: &[[u8; 32]], commits: &[[u8; 32]], offset: &[u8; 32], left: &EdwardsPoint, right: &EdwardsPoint) -> Scalar {
    let mut body = Vec::new();
    body.extend(domain("CLSAG_round"));
    for key in keys {
        body.extend(key);
    }
    for commit in commits {
        body.extend(commit);
    }
    body.extend(offset);
    body.extend(message);
    body.extend(left.compress().to_bytes());
    body.extend(right.compress().to_bytes());
    hash_scalar(&body)
}

fn pack(domain_key: &[[u8; 32]], keys: &[[u8; 32]], commits: &[[u8; 32]], image: &[u8; 32], aux: &[u8; 32], offset: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    for word in domain_key {
        body.extend(word);
    }
    for key in keys {
        body.extend(key);
    }
    for commit in commits {
        body.extend(commit);
    }
    body.extend(image);
    body.extend(aux);
    body.extend(offset);
    body
}

fn nonzero(commits: &[[u8; 32]], offset: &[u8; 32]) -> Result<Vec<EdwardsPoint>, ArbError> {
    let shift = decompress(offset).ok_or(ArbError("clsag offset"))?;
    commits.iter().map(|commit| decompress(commit).map(|point| point - shift)).collect::<Option<Vec<_>>>().ok_or(ArbError("clsag commit"))
}

fn points(keys: &[[u8; 32]]) -> Result<Vec<EdwardsPoint>, ArbError> {
    keys.iter().map(decompress).collect::<Option<Vec<_>>>().ok_or(ArbError("clsag key"))
}

fn compress_all(points: &[EdwardsPoint]) -> Vec<[u8; 32]> {
    points.iter().map(|point| point.compress().to_bytes()).collect()
}

fn hash_to_point(input: &[u8; 32]) -> EdwardsPoint {
    let mut seed = keccak(input);
    for _ in 0..64 {
        if let Some(point) = CompressedEdwardsY(seed).decompress() {
            let cleared = point.mul_by_cofactor();
            if !cleared.is_small_order() {
                return cleared;
            }
        }
        seed = keccak(&seed);
    }
    EdwardsPoint::mul_base(&Scalar::from(1_u64)).mul_by_cofactor()
}

fn hash_scalar(bytes: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak(bytes))
}

fn expand(seed: &[u8; 32], label: &[u8], index: usize) -> Scalar {
    let mut body = Vec::new();
    body.extend(seed);
    body.extend(label);
    body.extend((index as u32).to_le_bytes());
    hash_scalar(&body)
}

fn domain(text: &str) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let bytes = text.as_bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(&Keccak256::digest(bytes));
    out
}

fn decompress(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*bytes).decompress()
}

#[cfg(test)]
mod tests {
    use super::{sign, verify, ClsagJob};
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;

    #[test]
    fn a_signed_ring_verifies_and_a_different_message_does_not() -> Result<(), String> {
        let spend = Scalar::from(11_u64);
        let blind = Scalar::from(5_u64);
        let decoy_a = Scalar::from(2_u64);
        let decoy_b = Scalar::from(3_u64);
        let decoy_blind_a = Scalar::from(7_u64);
        let decoy_blind_b = Scalar::from(9_u64);
        let point = |scalar: Scalar| (&scalar * ED25519_BASEPOINT_TABLE).compress().to_bytes();
        let keys = [point(decoy_a), point(spend), point(decoy_b)];
        let commits = [point(decoy_blind_a), point(blind), point(decoy_blind_b)];
        let offset = EdwardsPoint::identity().compress().to_bytes();
        let message = [4_u8; 32];
        let seed = [8_u8; 32];
        let spend_b = spend.to_bytes();
        let blind_b = blind.to_bytes();
        let sig = sign(ClsagJob {
            message: &message,
            spend: &spend_b,
            blind: &blind_b,
            real: 1,
            keys: &keys,
            commits: &commits,
            offset: &offset,
            seed: &seed,
        }).map_err(|err| err.0.to_string())?;
        if !verify(&message, &sig, &keys, &commits, &offset).map_err(|err| err.0.to_string())? {
            return Err("verify".into());
        }
        let mut other = message;
        other[0] ^= 1;
        if verify(&other, &sig, &keys, &commits, &offset).map_err(|err| err.0.to_string())? {
            return Err("tampered message verified".into());
        }
        Ok(())
    }
}

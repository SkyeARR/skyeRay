//! Digest-then-sign helpers for secp256k1.
//!
//! PKCS#11 `CKM_ECDSA` (`0x00001041`) signs a caller-supplied digest and
//! returns `r || s`, each `nLen` octets. `CKM_ECDSA_SHA256` (`0x00001044`)
//! hashes inside the token with SHA-256, which is not Keccak and not a
//! Bitcoin sighash, so the middleware refuses it. Low-S replaces `s` with
//! `n - s` when `s` is above the half order. The recovery id is the `v` in
//! {0, 1} whose recovered point matches the cached public key. The token
//! never sees DER; a DER blob from a non-compliant module is unpacked here.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

/// `CKM_ECDSA`. Raw digest in, `r || s` out.
pub(crate) const CKM_ECDSA: u64 = 0x0000_1041;
/// `CKM_ECDSA_SHA256`. Hashes inside the token. Not used.
pub(crate) const CKM_ECDSA_SHA256: u64 = 0x0000_1044;

/// True only for the raw ECDSA mechanism.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn raw_ecdsa(mechanism: u64) -> bool {
    mechanism == CKM_ECDSA
}

/// Hashed ECDSA mechanisms from PKCS#11. The middleware pre-hashes and must not request these.
///
/// `0x1042` SHA-1, `0x1043` SHA-224, `0x1044` SHA-256, `0x1045` SHA-384,
/// `0x1046` SHA-512, `0x1047`–`0x104A` SHA-3.
pub(crate) fn hashed_ecdsa(mechanism: u64) -> bool {
    matches!(
        mechanism,
        0x0000_1042
            | 0x0000_1043
            | CKM_ECDSA_SHA256
            | 0x0000_1045
            | 0x0000_1046
            | 0x0000_1047
            | 0x0000_1048
            | 0x0000_1049
            | 0x0000_104A
    )
}

/// `r || s` from a raw 64-byte signature or from an ECDSA-Sig-Value DER sequence.
pub(crate) fn compact_signature(raw: &[u8]) -> Result<[u8; 64], &'static str> {
    if raw.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    if raw.first() != Some(&0x30) {
        return Err("secp256k1 signature is not 64 bytes");
    }
    let body = der_body(raw)?;
    let (r, rest) = der_integer(body)?;
    let (s, rest) = der_integer(rest)?;
    if !rest.is_empty() {
        return Err("secp256k1 signature rejected");
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&scalar32(r)?);
    out[32..].copy_from_slice(&scalar32(s)?);
    Ok(out)
}

/// Force low-S. Returns whether `s` changed.
pub(crate) fn normalize_low_s(raw: &mut [u8]) -> Result<bool, &'static str> {
    if raw.len() != 64 {
        return Err("secp256k1 signature is not 64 bytes");
    }
    let signature = Signature::from_slice(raw).map_err(|_| "secp256k1 signature rejected")?;
    let Some(low) = signature.normalize_s() else {
        return Ok(false);
    };
    raw.copy_from_slice(&low.to_bytes());
    Ok(true)
}

/// `v` such that recovering the digest yields the cached public key.
///
/// `public_key` may be SEC1 compressed, uncompressed, a raw 64-byte X||Y,
/// or a DER OCTET STRING wrapping one of those.
pub(crate) fn recovery_id(
    digest: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<u8, &'static str> {
    if digest.len() != 32 || signature.len() != 64 {
        return Err("secp256k1 recovery input");
    }
    let signature = Signature::from_slice(signature).map_err(|_| "secp256k1 signature rejected")?;
    let wanted = uncompressed(public_key)?;
    for recid in 0u8..2 {
        let id = RecoveryId::from_byte(recid).ok_or("secp256k1 recovery id")?;
        let Ok(key) = VerifyingKey::recover_from_prehash(digest, &signature, id) else {
            continue;
        };
        if key.to_encoded_point(false).as_bytes() == wanted.as_slice() {
            return Ok(recid);
        }
    }
    Err("secp256k1 recovery did not match the cached public key")
}

/// Uncompressed SEC1 point, `04 || X || Y`.
pub(crate) fn uncompressed(public_key: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bytes = point_bytes(public_key)?;
    let key = VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| "secp256k1 public key rejected")?;
    Ok(key.to_encoded_point(false).as_bytes().to_vec())
}

/// Compressed SEC1 point, 33 bytes. Bitcoin witness assembly requires this form.
pub(crate) fn compress_point(public_key: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bytes = point_bytes(public_key)?;
    let key = VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| "secp256k1 public key rejected")?;
    Ok(key.to_encoded_point(true).as_bytes().to_vec())
}

/// Inner bytes of a DER OCTET STRING, if `bytes` is exactly one.
pub(crate) fn octet_string(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.first() != Some(&0x04) || bytes.len() < 2 {
        return None;
    }
    let (len, header) = if bytes[1] < 0x80 {
        (bytes[1] as usize, 2usize)
    } else {
        let width = (bytes[1] & 0x7f) as usize;
        if width == 0 || width > 2 || bytes.len() < 2 + width {
            return None;
        }
        let mut len = 0usize;
        for byte in &bytes[2..2 + width] {
            len = (len << 8) | usize::from(*byte);
        }
        (len, 2 + width)
    };
    if len == 0 || bytes.len() != header + len {
        return None;
    }
    Some(&bytes[header..header + len])
}

fn point_bytes(public_key: &[u8]) -> Result<Vec<u8>, &'static str> {
    if VerifyingKey::from_sec1_bytes(&sec1_candidate(public_key)).is_ok() {
        return Ok(sec1_candidate(public_key));
    }
    if let Some(inner) = octet_string(public_key) {
        let candidate = sec1_candidate(inner);
        if VerifyingKey::from_sec1_bytes(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err("secp256k1 public key rejected")
}

fn sec1_candidate(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 64 {
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(bytes);
        sec1
    } else {
        bytes.to_vec()
    }
}

fn der_body(bytes: &[u8]) -> Result<&[u8], &'static str> {
    if bytes.first() != Some(&0x30) {
        return Err("secp256k1 signature rejected");
    }
    let (body, rest) = der_length(&bytes[1..])?;
    if !rest.is_empty() {
        return Err("secp256k1 signature rejected");
    }
    Ok(body)
}

fn der_length(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let first = *bytes.first().ok_or("secp256k1 signature rejected")?;
    if first < 0x80 {
        let len = first as usize;
        if bytes.len() < 1 + len {
            return Err("secp256k1 signature rejected");
        }
        return Ok((&bytes[1..1 + len], &bytes[1 + len..]));
    }
    let width = (first & 0x7f) as usize;
    if width == 0 || width > 2 || bytes.len() < 1 + width {
        return Err("secp256k1 signature rejected");
    }
    let mut len = 0usize;
    for byte in &bytes[1..1 + width] {
        len = (len << 8) | usize::from(*byte);
    }
    let start = 1 + width;
    if bytes.len() < start + len {
        return Err("secp256k1 signature rejected");
    }
    Ok((&bytes[start..start + len], &bytes[start + len..]))
}

fn der_integer(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if bytes.first() != Some(&0x02) {
        return Err("secp256k1 signature rejected");
    }
    der_length(&bytes[1..])
}

fn scalar32(bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    let bytes = if bytes.first() == Some(&0x00) {
        let next = bytes
            .get(1)
            .copied()
            .ok_or("secp256k1 signature rejected")?;
        if next < 0x80 {
            return Err("secp256k1 signature rejected");
        }
        &bytes[1..]
    } else if bytes.first().copied().unwrap_or(0x80) >= 0x80 {
        return Err("secp256k1 signature rejected");
    } else {
        bytes
    };
    if bytes.is_empty() || bytes.len() > 32 {
        return Err("secp256k1 signature rejected");
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;
    use k256::elliptic_curve::ff::PrimeField;

    #[test]
    fn hashed_ecdsa_is_not_the_raw_mechanism() {
        assert!(raw_ecdsa(CKM_ECDSA));
        assert!(!raw_ecdsa(CKM_ECDSA_SHA256));
        assert!(hashed_ecdsa(CKM_ECDSA_SHA256));
        assert!(hashed_ecdsa(0x0000_1042));
        assert!(hashed_ecdsa(0x0000_104A));
        assert!(!hashed_ecdsa(CKM_ECDSA));
    }

    #[test]
    fn low_s_and_recovery_match_the_cached_key() {
        let signing = SigningKey::from_slice(&[9u8; 32]).expect("key");
        let digest = [3u8; 32];
        let (signature, _) = signing.sign_prehash_recoverable(&digest).expect("sign");
        let mut raw = signature.to_bytes().to_vec();
        let public_key = signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let changed = normalize_low_s(&mut raw).expect("low s");
        let again = normalize_low_s(&mut raw).expect("stable");
        assert!(!again);
        let recid = recovery_id(&digest, &raw, &public_key).expect("v");
        assert!(recid <= 1);
        let compressed = compress_point(&public_key).expect("compress");
        assert_eq!(compressed.len(), 33);
        assert_eq!(
            recovery_id(&digest, &raw, &compressed).expect("compressed v"),
            recid
        );
        let mut wrapped = vec![0x04, compressed.len() as u8];
        wrapped.extend_from_slice(&compressed);
        assert_eq!(
            recovery_id(&digest, &raw, &wrapped).expect("der point"),
            recid
        );
        let mut other = public_key.clone();
        other[4] ^= 0xff;
        assert!(recovery_id(&digest, &raw, &other).is_err());
        let _ = changed;
    }

    #[test]
    fn der_high_s_normalizes_and_still_recovers() {
        let signing = SigningKey::from_slice(&[9u8; 32]).expect("key");
        let digest = [3u8; 32];
        let (signature, _) = signing.sign_prehash_recoverable(&digest).expect("sign");
        let mut low = signature.to_bytes();
        normalize_low_s(&mut low).expect("low");
        let parsed = Signature::from_slice(&low).expect("parsed");
        let (r, s) = parsed.split_bytes();
        let scalar = Option::<k256::Scalar>::from(k256::Scalar::from_repr(s)).expect("scalar");
        let flipped = (-scalar).to_repr();
        let der = der_sig(r.as_slice(), flipped.as_slice());
        let mut compact = compact_signature(&der).expect("compact").to_vec();
        assert!(normalize_low_s(&mut compact).expect("normalize"));
        assert_eq!(compact.as_slice(), low.as_slice());
        let public_key = signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        assert!(recovery_id(&digest, &compact, &public_key).is_ok());
    }

    fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
        let r = der_int(r);
        let s = der_int(s);
        let mut body = r;
        body.extend(s);
        let mut out = vec![0x30, body.len() as u8];
        out.extend(body);
        out
    }

    fn der_int(bytes: &[u8]) -> Vec<u8> {
        let mut content = bytes.to_vec();
        if content.first().copied().unwrap_or(0) >= 0x80 {
            content.insert(0, 0x00);
        }
        let mut out = vec![0x02, content.len() as u8];
        out.extend(content);
        out
    }
}

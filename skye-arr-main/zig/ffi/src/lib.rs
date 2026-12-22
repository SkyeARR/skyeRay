//! Calls into `skye-arr-main/zig`. The sources are Zig. This file is the FFI.
//!
//! `unsafe` is allowed here and nowhere else on this boundary. The functions
//! below check lengths before they return bytes to Rust.

#![allow(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

unsafe extern "C" {
    fn skye_sha256(input: *const u8, len: usize, out: *mut u8);
    fn skye_double_sha256(input: *const u8, len: usize, out: *mut u8);
    fn skye_keccak256(input: *const u8, len: usize, out: *mut u8);
    fn skye_rlp_bytes(input: *const u8, len: usize, out: *mut u8, cap: usize) -> usize;
    fn skye_rlp_list(payload: *const u8, len: usize, out: *mut u8, cap: usize) -> usize;
    fn skye_shortvec(value: u64, out: *mut u8, cap: usize) -> usize;
    fn skye_tick_encode(input: *const u8, len: usize, out: *mut u8, cap: usize) -> usize;
    fn skye_tick_decode(
        input: *const u8,
        len: usize,
        out: *mut u8,
        cap: usize,
        payload_len: *mut usize,
    ) -> usize;
}

/// SHA-256 computed in `zig/hash.zig`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { skye_sha256(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    out
}

/// SHA-256 of SHA-256, computed in `zig/hash.zig`.
pub fn double_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { skye_double_sha256(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    out
}

/// Keccak-256 computed in `zig/hash.zig`. Not SHA3-256.
pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { skye_keccak256(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    out
}

/// RLP string from `zig/tx.zig`.
pub fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bytes.len() + 16];
    let wrote = unsafe { skye_rlp_bytes(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len()) };
    out.truncate(wrote);
    out
}

/// RLP list header around an already encoded payload. Built in `zig/tx.zig`.
pub fn rlp_list_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + 16];
    let wrote =
        unsafe { skye_rlp_list(payload.as_ptr(), payload.len(), out.as_mut_ptr(), out.len()) };
    out.truncate(wrote);
    out
}

/// Solana shortvec from `zig/tx.zig`.
pub fn shortvec(value: usize) -> Vec<u8> {
    let mut out = [0u8; 10];
    let wrote = unsafe { skye_shortvec(value as u64, out.as_mut_ptr(), out.len()) };
    out[..wrote].to_vec()
}

/// Resident tick frame from `zig/messaging.zig`.
pub fn tick_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + 4];
    let wrote =
        unsafe { skye_tick_encode(payload.as_ptr(), payload.len(), out.as_mut_ptr(), out.len()) };
    out.truncate(wrote);
    out
}

/// Inverse of [`tick_encode`].
pub fn tick_decode(frame: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; frame.len()];
    let mut payload_len = 0usize;
    let consumed = unsafe {
        skye_tick_decode(
            frame.as_ptr(),
            frame.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut payload_len,
        )
    };
    if consumed == 0 || consumed != frame.len() {
        return None;
    }
    out.truncate(payload_len);
    Some(out)
}

/// Bytes of `zig/pkcs11.zig`, built as `libskye_pkcs11.so`.
pub fn pkcs11_harness() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/lib/libskye_pkcs11.so"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zig_hash_rlp_and_tick_match_the_vectors() {
        assert_eq!(
            keccak256(b""),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70,
            ]
        );
        assert_ne!(sha256(b""), keccak256(b""));
        assert_eq!(double_sha256(b"sighash"), sha256(&sha256(b"sighash")));
        assert_eq!(rlp_bytes(b""), vec![0x80]);
        assert_eq!(rlp_bytes(&[0x01]), vec![0x01]);
        assert_eq!(rlp_list_payload(b""), vec![0xc0]);
        assert_eq!(shortvec(128), vec![0x80, 0x01]);
        assert_eq!(
            tick_decode(&tick_encode(b"ray buy")).as_deref(),
            Some(&b"ray buy"[..])
        );
        assert!(pkcs11_harness().len() > 64);
    }
}

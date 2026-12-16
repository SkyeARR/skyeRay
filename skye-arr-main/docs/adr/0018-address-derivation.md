# ADR 0018 — Ethereum address derivation

* Status: accepted
* Date: 2026-12-16
* Deciders: SkyeARR (owner). The owner directed this derivation on 2026-12-16. No hybrid seal bytes were invented.

## Context

ADR 0015 uses Keccak-256 as the Ethereum signing digest: the 32 digest bytes are the ECDSA message. An account address is a different use of the same hash. It is Keccak-256 of the uncompressed public key, not of a transaction preimage. Compiling a temporary crate to derive an address is rejected. `sha3::Keccak256` is already in the lockfile and is the correct Keccak, not NIST SHA3-256.

## Decision

ADR 0015 does not cover address derivation. This ADR does.

`domain-execution` `ethereum_address` takes the 64-byte X||Y coordinate (no `0x04` prefix), hashes it with `sha3::Keccak256`, and returns the last 20 bytes. The empty-string digest and the secp256k1 generator address are test vectors in `lifecycle::tests`. No new registry crate is added. The function does not sign, does not hold a key, and does not broadcast.

## Consequences

Callers that need an address use `ethereum_address`. Callers that need a signing digest keep using `signing_digest`. The two outputs must not be treated as interchangeable. `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` stay false. This ADR is not a live-send flag.

## Record

No seal bytes were written into this file. No funding address was recorded here.

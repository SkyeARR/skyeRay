# ADR 0015 — Chain signature algorithms

* Status: accepted
* Date: 2026-12-15
* Deciders: SkyeARR (owner). On 2026-12-16 the owner directed that a separate signature artifact is not required. No hybrid seal bytes were invented.

## Context

The record seal is hybrid Ed25519 + ML-DSA-65 (`adapter-integrity` `crypto::verify_sha256_hybrid`). Chain transaction signatures are a different key hierarchy. The final directive asked for this addendum at number 0015. Treasury, previously drafted at 0015 because 0008 was already the tooling baseline, is ADR 0016.

## Decision

Approved for chain transaction signing only. On 2026-12-16 the owner directed that a separate signature artifact is not required. No hybrid seal bytes were invented. That waiver is not `ADR_0010_SIGNED` and it is not `TESTNET_CYCLE_RECORDED`.

* Bitcoin secp256k1 ECDSA: `aws-lc-rs` 1.19 `ECDSA_P256K1_SHA256_FIXED` / `ECDSA_P256K1_SHA256_FIXED_SIGNING`. Verification passes SHA-256(preimage) into that algorithm so the library hashes again (double SHA-256). The txid is double SHA-256 of the signed raw transaction and is not the signing digest. Signature length 64. Public key length 33 or 65.
* Ethereum secp256k1 over a Keccak-256 prehash: the 32 digest bytes are imported with `Digest::import_less_safe` labeled SHA-256 and checked with `verify_digest`, so they are not hashed again. A 65-byte signature drops the recovery id and checks the first 64 bytes. SHA3-256 is not used.
* Solana: `ed25519-dalek` 2 `VerifyingKey::verify_strict` over the 32-byte SHA-256 digest. Signature length 64. Public key length 32.

Not linked, and refused with `AlgorithmUnlinked` rather than a new crate or a homemade cipher:

* BIP-340 Schnorr. `aws-lc-rs` 1.19 has no Schnorr verify. After the length check (signature 64, x-only public key 32), Schnorr stays `AlgorithmUnlinked`.

`k256` / `secp256k1` are not added. No new registry crate. The record seal stays hybrid Ed25519 + ML-DSA-65 and is not a chain key.

## Consequences

Adapters may build a preimage and may verify Solana, Bitcoin ECDSA, and an Ethereum Keccak prehash with the crates already in the lockfile. They must not claim a Schnorr signature verified. Address derivation is not a signing digest. ADR 0018 hashes the 64-byte public key with the same `sha3::Keccak256` and keeps the last 20 bytes. No temporary crate is compiled for that hash. Live broadcast goes through `guarded_broadcast` when the remote identity is Ethereum mainnet or Sepolia, Bitcoin mainnet or signet, or Solana mainnet-beta or devnet, and only after `SKYE_LIVE_CONFIRM=yes`.

## Record

secp256k1 ECDSA verification is linked. Ethereum verification uses the Keccak-256 digest as the ECDSA message. Schnorr stays refused because the locked library has no BIP-340 API. No seal bytes were written into this file. A later observation recorded the three testnet spends and set the live flags. This file still has no seal bytes.

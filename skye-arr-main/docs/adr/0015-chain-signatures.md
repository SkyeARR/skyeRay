# ADR 0015 — Chain signature algorithms

* Status: proposed
* Date: 2026-12-15
* Deciders: SkyeARR (owner). Drafted by the build agent. Not accepted until the owner signs.

## Context

The record seal is hybrid Ed25519 + ML-DSA-65 (`adapter-integrity` `crypto::verify_sha256_hybrid`). Chain transaction signatures are a different key hierarchy. The final directive asked for this addendum at number 0015. Treasury, previously drafted at 0015 because 0008 was already the tooling baseline, is ADR 0016.

## Decision

Approved for chain transaction signing only, and only after the owner signs this ADR:

* Bitcoin and any secp256k1 ECDSA path: `aws-lc-rs` 1.19 `ECDSA_P256K1_SHA256_FIXED` / `ECDSA_P256K1_SHA256_FIXED_SIGNING`. Bitcoin verification passes SHA-256(preimage) into that algorithm so the library hashes again (double SHA-256). The txid is double SHA-256 of the signed raw transaction and is not the signing digest.
* Solana: `ed25519-dalek` 2 `VerifyingKey::verify_strict` over the 32-byte SHA-256 digest. Signature length 64. Public key length 32.
* Keccak-256 digests: `sha3::Keccak256`. This is not SHA3-256.

Not linked, and refused with `AlgorithmUnlinked` rather than a new crate or a homemade cipher:

* BIP-340 Schnorr. `aws-lc-rs` 1.19 has no Schnorr verify. Schnorr stays refused.
* Ethereum secp256k1 over a Keccak-256 prehash. `aws-lc-rs` ECDSA algorithms always hash the input, and SHA3-256 is not Keccak-256. After the signature length check (64 or 65), verification returns `AlgorithmUnlinked`.

`k256` / `secp256k1` are not added. No new registry crate. The owner signs this ADR before any chain signature is treated as production. The record seal stays hybrid Ed25519 + ML-DSA-65 and is not a chain key.

## Consequences

Adapters may build a preimage and may verify Solana and Bitcoin ECDSA with the crates already in the lockfile. They must not claim an Ethereum or Schnorr signature verified. Live broadcast stays closed while `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` are false.

## Record

The first Ethereum cycle stays digest-only. A Keccak-prehash ECDSA verifier is not added, and secp256k1 verification stays off, until the owner signs this ADR. That signature is a separate act from this draft. This is a record, not an open question. Status stays proposed.

# ADR 0010 — Transaction lifecycle

* Status: accepted
* Date: 2026-12-15
* Deciders: SkyeARR (owner). On 2026-12-16 the owner directed that a separate signature artifact is not required. No hybrid seal bytes were invented. Acceptance of this text does not set `ADR_0010_SIGNED`. That flag stays false until a real testnet cycle is recorded.

## Context

`Plan` was intent without chain id, nonce, or a byte-identical retry rule. `LiveCapital` could broadcast in live mode.

## Decision

Build an unsigned payload from the plan. A separate signer process signs the SHA-256 digest. The same idempotency key accepts only the same bytes. Ethereum must be Sepolia (`chain_id` 11155111) with an explicit nonce. Bitcoin and Solana use chain id 0 in this reference and confirm by digest, not by a live txid. `domain_foundation::ADR_0010_SIGNED` is false. `LiveCapital` and `live_send` refuse while it is false.

Advanced raise: live mode no longer broadcasts on construction. The flag is the gate, and the test fails if the gate is removed.

## Consequences

Turning the flag on without a signed copy of this ADR would be a lie. The owner flips it in a later commit after WO-7 is recorded.

## Amendment (final directive, still proposed)

`Plan` and `UnsignedTx` carry `ChainRef`. Ethereum is `Evm { chain_id, nonce }` and chain id 1 is refused. Solana is devnet, confirmed by an Ed25519 signature at `finalized`. Bitcoin's chain id is not applicable; networks are signet or testnet4; `txid` is double SHA-256 of the signed raw transaction and is separate from `signing_digest`. `SigningDigestKind` is SHA-256, Keccak-256, or double SHA-256. The nonce lives only on the EVM variant and is not auto-bumped. `IdempotencyRecord` stores the key, the preimage hash, and the exact bytes. A different payload under the same key is a `RefusalArtifact` naming both hashes. Receipt deadlines are 12 confirmations (Ethereum), 6 confirmations (Bitcoin), and `finalized` (Solana). `PendingTimeout` is a lifecycle error. The software signer is the first-cycle boundary. `broadcast_now` stays closed in this module because it has no socket and the two flags are false. This amendment does not turn the live-send flag on. `ADR_0010_SIGNED` and `TESTNET_CYCLE_RECORDED` stay false because no cycle was broadcast. A separate signature artifact is not outstanding.
